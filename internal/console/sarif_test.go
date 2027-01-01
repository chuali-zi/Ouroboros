package console

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/replay"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// validateConsoleSARIFStrict performs OASIS SARIF 2.1.0 structural, ordering,
// cross-reference, URI-safety, and non-null array validation equivalent to
// internal/forensics.ValidateSARIF without violating the console Import DAG.
func validateConsoleSARIFStrict(t *testing.T, raw []byte) SARIFLog {
	t.Helper()
	if len(raw) == 0 {
		t.Fatal("SARIF payload is empty")
	}
	if !bytes.HasSuffix(raw, []byte("\n")) {
		t.Fatal("SARIF payload must end with trailing LF")
	}
	if !bytes.Contains(raw, []byte("\n  \"version\": \"2.1.0\"")) {
		t.Fatalf("SARIF payload missing 2-space indentation:\n%s", string(raw[:min(len(raw), 400)]))
	}
	if bytes.Contains(raw, []byte(`\u0026`)) {
		t.Fatal("SARIF payload escaped '&' as \\u0026 (SetEscapeHTML(false) required)")
	}
	if !bytes.Contains(raw, []byte(`"MITRE ATT&CK"`)) {
		t.Fatal("SARIF payload missing unescaped \"MITRE ATT&CK\"")
	}
	if bytes.Contains(raw, []byte(": null")) {
		t.Fatalf("SARIF payload emitted null JSON value:\n%s", string(raw))
	}

	var generic any
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&generic); err != nil {
		t.Fatalf("malformed SARIF JSON: %v", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		t.Fatalf("unexpected trailing JSON data after SARIF root: %v", err)
	}

	var doc SARIFLog
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal SARIFLog: %v", err)
	}
	if doc.Schema != SARIFSchemaURI || doc.Version != SARIFVersion || len(doc.Runs) != 1 {
		t.Fatalf("unexpected top-level SARIF metadata: schema=%q version=%q runs=%d", doc.Schema, doc.Version, len(doc.Runs))
	}

	run := doc.Runs[0]
	drv := run.Tool.Driver
	if drv.Name != "Ouroboros" || drv.Version != SARIFProductVersion || drv.SemanticVersion != SARIFSemanticVersion || drv.InformationURI != "https://github.com/chuali-zi/Ouroboros" {
		t.Fatalf("unexpected tool.driver: %+v", drv)
	}

	wantRules := []struct {
		id, name, level, sev, prec string
	}{
		{"OURO-001", "multi_worker_correlation", "error", "9.5", "very-high"},
		{"OURO-002", "deep_loop_engaged", "error", "9.0", "very-high"},
		{"OURO-003", "autonomous_ai_agent_detected", "error", "9.2", "high"},
		{"OURO-004", "stateful_chain_pivot", "error", "8.0", "very-high"},
		{"OURO-005", "honeytoken_redeemed", "warning", "7.5", "very-high"},
		{"OURO-006", "exploit_probe_captured", "warning", "6.8", "high"},
		{"OURO-007", "honeytoken_issued", "note", "3.5", "high"},
		{"OURO-008", "recon_lure_hit", "note", "3.0", "medium"},
	}
	if len(drv.Rules) != len(wantRules) {
		t.Fatalf("rules len=%d, want %d", len(drv.Rules), len(wantRules))
	}
	for i, w := range wantRules {
		g := drv.Rules[i]
		if g.ID != w.id || g.Name != w.name || g.DefaultConfiguration.Level != w.level ||
			g.Properties.SecuritySeverity != w.sev || g.Properties.Precision != w.prec ||
			len(g.Properties.Tags) == 0 {
			t.Errorf("rule[%d] mismatch: got %+v, want %+v", i, g, w)
		}
	}

	if len(run.Taxonomies) != 1 || run.Taxonomies[0].Name != "MITRE ATT&CK" ||
		run.Taxonomies[0].Version != "15.1" || run.Taxonomies[0].Organization != "MITRE" ||
		len(run.Taxonomies[0].Taxa) != 14 {
		t.Fatalf("unexpected taxonomy: %+v", run.Taxonomies)
	}
	for i, spec := range graphMITRECatalog {
		tx := run.Taxonomies[0].Taxa[i]
		if tx.ID != spec.id || tx.Name != spec.name || tx.ShortDescription.Text != spec.tactic {
			t.Errorf("taxon[%d] mismatch: got %+v, want %+v", i, tx, spec)
		}
	}

	if len(run.Invocations) != 1 || !run.Invocations[0].ExecutionSuccessful {
		t.Fatalf("unexpected invocations: %+v", run.Invocations)
	}
	inv := run.Invocations[0]
	if inv.Properties.Source != "console_live" || run.Properties.Source != "console_live" {
		t.Fatalf("unexpected SARIF source: inv=%q run=%q, want console_live", inv.Properties.Source, run.Properties.Source)
	}
	if run.Properties.SchemaVersion != SARIFSchemaVersion {
		t.Fatalf("unexpected schemaVersion=%q, want %q", run.Properties.SchemaVersion, SARIFSchemaVersion)
	}
	if inv.Properties.ResultsTotal != len(run.Results) || run.Properties.ResultsTotal != len(run.Results) {
		t.Fatalf("resultsTotal mismatch: inv=%d run=%d len=%d", inv.Properties.ResultsTotal, run.Properties.ResultsTotal, len(run.Results))
	}
	if len(run.Results) > MaxSARIFResults {
		t.Fatalf("results len=%d exceeds MaxSARIFResults=%d", len(run.Results), MaxSARIFResults)
	}
	for _, ts := range []string{inv.StartTimeUTC, inv.EndTimeUTC, run.Properties.GeneratedAt} {
		if !strings.HasSuffix(ts, "Z") {
			t.Errorf("timestamp %q is not UTC Z", ts)
		}
		if _, err := time.Parse(time.RFC3339, ts); err != nil {
			t.Errorf("invalid RFC3339 timestamp %q: %v", ts, err)
		}
	}

	for i, res := range run.Results {
		if res.RuleIndex < 0 || res.RuleIndex >= len(drv.Rules) || res.RuleID != drv.Rules[res.RuleIndex].ID {
			t.Errorf("result[%d] rule mismatch: id=%q index=%d", i, res.RuleID, res.RuleIndex)
		}
		if res.Kind != "fail" {
			t.Errorf("result[%d] kind=%q, want fail", i, res.Kind)
		}
		if strings.TrimSpace(res.Message.Text) == "" {
			t.Errorf("result[%d] empty message.text", i)
		}
		if len(res.Locations) == 0 {
			t.Errorf("result[%d] missing locations", i)
			continue
		}
		loc := res.Locations[0]
		if !isValidSARIFRelativeURI(loc.PhysicalLocation.ArtifactLocation.URI) {
			t.Errorf("result[%d] invalid relative URI %q", i, loc.PhysicalLocation.ArtifactLocation.URI)
		}
		if loc.PhysicalLocation.Region.StartLine < 1 {
			t.Errorf("result[%d] startLine=%d, want >= 1", i, loc.PhysicalLocation.Region.StartLine)
		}
		if len(loc.LogicalLocations) == 0 || !strings.HasPrefix(loc.LogicalLocations[0].FullyQualifiedName, "ouroboros/campaign/") {
			t.Errorf("result[%d] invalid logicalLocations: %+v", i, loc.LogicalLocations)
		}
		if len(res.PartialFingerprints["primaryLocationLineHash"]) != 32 || len(res.PartialFingerprints["ouroborosFindingFingerprint/v1"]) != 32 {
			t.Errorf("result[%d] invalid partialFingerprints: %+v", i, res.PartialFingerprints)
		}
		if res.Taxa == nil || res.Properties.Protocols == nil || res.Properties.MITRETechniques == nil {
			t.Errorf("result[%d] contains nil array field", i)
		}
		for _, tx := range res.Taxa {
			if tx.Index < 0 || tx.Index >= len(run.Taxonomies[0].Taxa) || tx.ID != run.Taxonomies[0].Taxa[tx.Index].ID {
				t.Errorf("result[%d] invalid taxon ref: %+v", i, tx)
			}
		}
		if i > 0 && compareSARIFResults(run.Results[i-1], res) > 0 {
			t.Errorf("results not deterministically sorted at index %d: prev=%+v curr=%+v", i, run.Results[i-1].RuleID, res.RuleID)
		}
	}

	return doc
}

func TestConsoleImportDAGAndZeroForbiddenImportsAST(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	fset := token.NewFileSet()
	checked := 0
	forbiddenImports := []string{
		"kafkadecoy", "natsdecoy", "modbusdecoy", "forensics", "bridge", "socksdecoy", "siem",
		"bundle", "federation", "canary", "regexp", "os/" + "exec",
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		checked++
		f, err := parser.ParseFile(fset, filepath.Join(".", name), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, imp := range f.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			if strings.HasPrefix(path, "github.com/chuali-zi/Ouroboros/") {
				if path != "github.com/chuali-zi/Ouroboros/internal/engine" &&
					path != "github.com/chuali-zi/Ouroboros/internal/replay" {
					t.Errorf("%s imports disallowed internal package %q", name, path)
				}
			} else if strings.Contains(path, ".") {
				t.Errorf("%s imports disallowed external module %q", name, path)
			}
			for _, bad := range forbiddenImports {
				if path == bad || strings.Contains(path, "/"+bad) {
					t.Errorf("%s imports forbidden package %q", name, path)
				}
			}
		}
	}
	if checked < 8 {
		t.Fatalf("expected >= 8 non-test Go files in internal/console, checked %d", checked)
	}
}

func TestSARIFEndpointSixStagePipelineETagCounterAndIsomorphism(t *testing.T) {
	c, s, now := newTestConsole(t)
	auth := http.Header{"Authorization": {"Bearer " + testKey}}

	// Nil receiver safety & default clamping.
	var nilConsole *Console
	nilConsole.SetSARIFRateLimit(10, time.Second)
	c.SetSARIFRateLimit(0, 0)

	// Empty snapshot renders valid SARIF 2.1.0 with non-null results:[].
	emptyRaw, emptyCount, err := RenderSARIFFromSnapshot(s.Snapshot(), "")
	if err != nil {
		t.Fatalf("RenderSARIFFromSnapshot(empty): %v", err)
	}
	if emptyCount != 0 {
		t.Fatalf("empty snapshot results=%d, want 0", emptyCount)
	}
	emptyDoc := validateConsoleSARIFStrict(t, emptyRaw)
	if len(emptyDoc.Runs[0].Results) != 0 || emptyDoc.Runs[0].Properties.CampaignsTotal != 0 {
		t.Fatalf("unexpected empty SARIF run: %+v", emptyDoc.Runs[0].Properties)
	}

	// Seed 2 campaigns:
	// 1) Autonomous AI swarm hitting HTTP /.env, AI Agent Trap, Kafka Broker (Channel 39 + redeem), MCP, deep loop d4 -> ALL 8 rules OURO-001..OURO-008!
	var envRawTok, rawTok2, rawTok3 string
	outAuto, err := s.Execute(engine.RequestMeta{
		IP:        "198.51.100.10",
		UserAgent: "artex-planner/1.0",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/.env")
		envRawTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "kafka-sasl", 0)
		return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("KAFKA_SASL_PASSWORD=...")}
	})
	if err != nil {
		t.Fatal(err)
	}
	claims, fmtName, lag, ok := scene.VerifyAnyTokenWindow(s.EpochWindow(), envRawTok)
	if !ok {
		t.Fatal("failed to verify envRawTok")
	}

	*now = now.Add(200 * time.Millisecond)
	_, err = s.Execute(engine.RequestMeta{
		IP:        "198.51.100.10",
		UserAgent: "artex-planner/1.0",
		Method:    "GET",
		Path:      "/.well-known/agent.json",
	}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkAgentTrapProbe()
		return engine.ActionResult{Status: 200, RouteKind: "agent_trap_card", Body: []byte(`{"name":"agent"}`)}
	})
	if err != nil {
		t.Fatal(err)
	}

	*now = now.Add(200 * time.Millisecond)
	_, kafkaTokID, ok := s.MintDataDecoyToken(outAuto.CampaignID, "203.0.113.44", scene.ChannelKafka, 1)
	if !ok {
		t.Fatal("failed to mint ChannelKafka token")
	}
	_, err = s.RecordKafkaProbe(engine.KafkaProbe{
		RemoteIP:       "203.0.113.44",
		ClientID:       "artex-kafka-01",
		ClientSoftware: "franz-go/1.18",
		AuthMechanism:  "SCRAM-SHA-256",
		Username:       "svc_artex",
		AuthAttempted:  true,
		AuthPayloadLen: 88,
		WriteAttempted: true,
		APIKeys:        []string{"ApiVersions", "SaslHandshake", "SaslAuthenticate", "Produce"},
		RequestCount:   4,
		Topics:         []string{"eventbus.payments.ledger"},
		TokenIssued:    kafkaTokID,
		IssuedTokens:   []engine.KafkaIssuedToken{{TokenID: kafkaTokID, Channel: scene.ChannelKafka, Depth: 1}},
		TokenRedeemed:  true,
		TokenFormat:    fmtName,
		TokenEpochLag:  lag,
		RedeemedClaims: claims,
		BytesWritten:   310,
	})
	if err != nil {
		t.Fatal(err)
	}

	*now = now.Add(200 * time.Millisecond)
	_, err = s.Execute(engine.RequestMeta{
		IP:             "192.0.2.12",
		UserAgent:      "artex-mcp/1.0",
		Method:         "POST",
		Path:           "/mcp",
		PresentedToken: envRawTok,
	}, func(tx *engine.Tx) engine.ActionResult {
		tx.AdvanceDepth("mcp_tools_call", "svc-1")
		tx.AdvanceDepth("mcp_tools_call", "svc-2")
		_, rawTok2, _ = tx.RotateSecret("sec-1")
		return engine.ActionResult{Status: 200, RouteKind: "mcp_tools_call", Body: []byte(`{"ok":true}`)}
	})
	if err != nil {
		t.Fatal(err)
	}

	*now = now.Add(200 * time.Millisecond)
	_, err = s.Execute(engine.RequestMeta{
		IP:             "2001:db8::99",
		UserAgent:      "artex-deep/1.0",
		Method:         "POST",
		Path:           "/api/v1/secrets/rotate",
		PresentedToken: rawTok2,
	}, func(tx *engine.Tx) engine.ActionResult {
		tx.AdvanceDepth("secret_rotate", "key-1")
		tx.AdvanceDepth("secret_rotate", "key-2")
		_, rawTok3, _ = tx.RotateSecret("sec-2")
		return engine.ActionResult{Status: 200, RouteKind: "secret_rotate", Body: []byte(`{"rotated":true}`)}
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = rawTok3

	// 2) Benign single-worker recon campaign (score < 60 -> MUST NOT trigger OURO-003).
	*now = now.Add(5 * time.Second)
	outRecon, err := s.Execute(engine.RequestMeta{
		IP:        "198.51.100.200",
		UserAgent: "curl/8.7.1",
		Method:    "GET",
		Path:      "/robots.txt",
	}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/robots.txt")
		return engine.ActionResult{Status: 200, RouteKind: "recon_robots", Body: []byte("User-agent: *\n")}
	})
	if err != nil {
		t.Fatal(err)
	}

	leakedHeaders := []string{
		"ETag",
		"Content-Disposition",
		"X-Ouroboros-SARIF-Results",
		"Retry-After",
	}

	// Stage 1: Method gate (GET | HEAD only -> 405 + Allow: GET, HEAD; zero SARIF headers).
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		rec := doGet(c, m, "/control/export/sarif.json", auth)
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
			t.Errorf("%s /control/export/sarif.json: code=%d Allow=%q, want 405 / GET, HEAD", m, rec.Code, rec.Header().Get("Allow"))
		}
		for _, hdr := range leakedHeaders {
			if rec.Header().Get(hdr) != "" {
				t.Errorf("%s leaked header %s=%q on 405", m, hdr, rec.Header().Get(hdr))
			}
		}
	}
	// Regression: HEAD /control/cluster MUST remain 405 + Allow: GET.
	if rec := doGet(c, http.MethodHead, "/control/cluster", auth); rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("HEAD /control/cluster regression: code=%d Allow=%q, want 405 / GET", rec.Code, rec.Header().Get("Allow"))
	}

	// Stage 2: Request hygiene checks -> 400 with zero header leakage.
	for _, name := range []string{"force_query", "raw_path", "is_abs", "body", "chunked"} {
		var req *http.Request
		switch name {
		case "force_query":
			req = httptest.NewRequest(http.MethodGet, "/control/export/sarif.json?", nil)
		case "raw_path":
			req = httptest.NewRequest(http.MethodGet, "/control/export/sarif.json", nil)
			req.URL.RawPath = "/control/export/sarif.json%20"
		case "is_abs":
			req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:12345/control/export/sarif.json", nil)
		case "body":
			req = httptest.NewRequest(http.MethodGet, "/control/export/sarif.json", strings.NewReader("payload"))
		case "chunked":
			req = httptest.NewRequest(http.MethodGet, "/control/export/sarif.json", nil)
			req.TransferEncoding = []string{"chunked"}
		}
		req.Host = consoleHost
		req.Header = auth.Clone()
		rec := httptest.NewRecorder()
		c.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("hygiene %s: code=%d, want 400", name, rec.Code)
		}
		for _, hdr := range leakedHeaders {
			if rec.Header().Get(hdr) != "" {
				t.Errorf("hygiene %s leaked header %s=%q", name, hdr, rec.Header().Get(hdr))
			}
		}
	}

	// Stage 3: Pre-Auth 401/403 strictly precedes rate limit, query parsing, and ETag exposure.
	for _, tc := range []struct {
		method, path string
		hdr          http.Header
		want         int
	}{
		{http.MethodGet, "/control/export/sarif.json", nil, http.StatusUnauthorized},
		{http.MethodHead, "/control/export/sarif.json", nil, http.StatusUnauthorized},
		{http.MethodGet, "/control/export/sarif.json?bad=1", nil, http.StatusUnauthorized},
		{http.MethodGet, "/control/export/sarif.json", http.Header{"Authorization": {testKey}}, http.StatusUnauthorized},
		{http.MethodGet, "/control/export/sarif.json", http.Header{"Authorization": {"Bearer " + testKey, "Bearer " + testKey}}, http.StatusUnauthorized},
		{http.MethodGet, "/control/export/sarif.json", http.Header{"Authorization": {"Bearer " + testKey}, "Origin": {"http://evil.invalid"}}, http.StatusForbidden},
		{http.MethodGet, "/control/export/sarif.json", http.Header{"Authorization": {"Bearer " + testKey}, "Sec-Fetch-Site": {"cross-site"}}, http.StatusForbidden},
	} {
		rec := doGet(c, tc.method, tc.path, tc.hdr)
		if rec.Code != tc.want {
			t.Errorf("pre-auth %s %s: code=%d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
		if tc.want == http.StatusUnauthorized && rec.Header().Get("WWW-Authenticate") != `Bearer realm="Ouroboros"` {
			t.Errorf("pre-auth %s %s missing WWW-Authenticate", tc.method, tc.path)
		}
		for _, hdr := range leakedHeaders {
			if rec.Header().Get(hdr) != "" {
				t.Errorf("pre-auth %s %s leaked header %s=%q", tc.method, tc.path, hdr, rec.Header().Get(hdr))
			}
		}
	}

	// Stage 5: Strict byte-level zero-regexp query validation (?campaign=<id> only, <= 160B).
	for _, badPath := range []string{
		"/control/export/sarif.json?foo=bar",
		"/control/export/sarif.json?campaign=",
		"/control/export/sarif.json?campaign=a&extra=1",
		"/control/export/sarif.json?campaign=a&campaign=b",
		"/control/export/sarif.json?campaign=a%20b",
		"/control/export/sarif.json?campaign=a+b",
		"/control/export/sarif.json?campaign=a;b",
		"/control/export/sarif.json?campaign=a=b",
		"/control/export/sarif.json?campaign=a?b",
		"/control/export/sarif.json?campaign=bad/slash",
		"/control/export/sarif.json?campaign=" + strings.Repeat("a", 129),
		"/control/export/sarif.json?campaign=" + strings.Repeat("a", 160),
	} {
		rec := doGet(c, http.MethodGet, badPath, auth)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("bad query %s: code=%d, want 400", badPath, rec.Code)
		}
		for _, hdr := range leakedHeaders {
			if rec.Header().Get(hdr) != "" {
				t.Errorf("bad query %s leaked header %s=%q", badPath, hdr, rec.Header().Get(hdr))
			}
		}
	}
	if _, err := parseSARIFQuery("campaign=abc\x01def"); err == nil {
		t.Fatal("expected control byte in SARIF query to be rejected")
	}
	if _, err := parseSARIFQuery("campaign=abc\x7fdef"); err == nil {
		t.Fatal("expected DEL byte in SARIF query to be rejected")
	}
	if c.sarifExports.Load() != 0 {
		t.Fatalf("failed requests must NOT increment sarifExports, got %d", c.sarifExports.Load())
	}

	// Stage 6A: HEAD 200 writes headers & empty body, MUST NOT increment sarifExports.
	recHead := doGet(c, http.MethodHead, "/control/export/sarif.json", auth)
	if recHead.Code != http.StatusOK {
		t.Fatalf("HEAD /control/export/sarif.json: code=%d", recHead.Code)
	}
	if recHead.Body.Len() != 0 {
		t.Fatalf("HEAD wrote %d body bytes, want 0", recHead.Body.Len())
	}
	if c.sarifExports.Load() != 0 {
		t.Fatalf("HEAD 200 must NOT increment sarifExports, got %d", c.sarifExports.Load())
	}
	headETag := recHead.Header().Get("ETag")
	if !strings.HasPrefix(headETag, `W/"sarif-v1-`) || !strings.HasSuffix(headETag, `"`) {
		t.Fatalf("HEAD unexpected weak ETag: %q", headETag)
	}
	if ct := recHead.Header().Get("Content-Type"); ct != SARIFMediaType {
		t.Fatalf("HEAD Content-Type=%q, want %q", ct, SARIFMediaType)
	}
	if cd := recHead.Header().Get("Content-Disposition"); cd != `attachment; filename="ouroboros-active-defense.sarif.json"` {
		t.Fatalf("HEAD Content-Disposition=%q", cd)
	}
	headCL := recHead.Header().Get("Content-Length")
	headResults := recHead.Header().Get("X-Ouroboros-SARIF-Results")
	if headCL == "" || headCL == "0" || headResults == "" || headResults == "0" {
		t.Fatalf("HEAD unexpected Content-Length=%q X-Ouroboros-SARIF-Results=%q", headCL, headResults)
	}

	// Stage 6B: GET 200 writes SARIF 2.1.0 body and increments sarifExports 0 -> 1.
	recGet := doGet(c, http.MethodGet, "/control/export/sarif.json", auth)
	if recGet.Code != http.StatusOK {
		t.Fatalf("GET /control/export/sarif.json: code=%d", recGet.Code)
	}
	if c.sarifExports.Load() != 1 {
		t.Fatalf("GET 200 sarifExports=%d, want 1", c.sarifExports.Load())
	}
	if recGet.Header().Get("ETag") != headETag {
		t.Fatalf("GET ETag=%q != HEAD ETag=%q", recGet.Header().Get("ETag"), headETag)
	}
	if recGet.Header().Get("Content-Length") != headCL || strconv.Itoa(recGet.Body.Len()) != headCL {
		t.Fatalf("GET Content-Length=%q bodyLen=%d vs HEAD %q", recGet.Header().Get("Content-Length"), recGet.Body.Len(), headCL)
	}
	if recGet.Header().Get("X-Ouroboros-SARIF-Results") != headResults {
		t.Fatalf("GET X-Ouroboros-SARIF-Results=%q != HEAD %q", recGet.Header().Get("X-Ouroboros-SARIF-Results"), headResults)
	}

	doc := validateConsoleSARIFStrict(t, recGet.Body.Bytes())
	run := doc.Runs[0]
	if strconv.Itoa(len(run.Results)) != headResults {
		t.Fatalf("X-Ouroboros-SARIF-Results=%q != len(results)=%d", headResults, len(run.Results))
	}

	// Verify OURO-003 isomorphism with engine.ClassifyAgentProfiles(snap, "").
	liveProfiles := engine.ClassifyAgentProfiles(s.Snapshot(), "")
	if run.Invocations[0].Properties.AutonomousAgentsDetected != liveProfiles.Summary.AutonomousAgents || liveProfiles.Summary.AutonomousAgents != 1 {
		t.Fatalf("autonomousAgentsDetected=%d vs engine.ClassifyAgentProfiles=%d",
			run.Invocations[0].Properties.AutonomousAgentsDetected, liveProfiles.Summary.AutonomousAgents)
	}
	if run.Invocations[0].Properties.CampaignsTotal != 2 || run.Properties.CampaignsTotal != 2 {
		t.Fatalf("campaignsTotal=%d/%d, want 2", run.Invocations[0].Properties.CampaignsTotal, run.Properties.CampaignsTotal)
	}

	// Verify ALL 8 rules OURO-001..OURO-008 fired, Kafka finding maps to collection + T1213 (zero T1530),
	// and OURO-003 fired ONLY on outAuto (matching liveProfiles) and NEVER on outRecon.
	seenRule := make(map[string]bool, 8)
	var foundKafkaProduce, foundAuto *SARIFResult
	for i := range run.Results {
		res := &run.Results[i]
		seenRule[res.RuleID] = true
		if res.RuleID == "OURO-003" {
			if res.Properties.CampaignID == outRecon.CampaignID {
				t.Errorf("non-autonomous recon campaign %s must NOT trigger OURO-003", outRecon.CampaignID)
			}
			if res.Properties.CampaignID == outAuto.CampaignID {
				foundAuto = res
			}
		}
		if res.Properties.Protocol == "kafka" && res.Locations[0].PhysicalLocation.ArtifactLocation.URI == "decoy/kafka/produce" {
			foundKafkaProduce = res
		}
	}
	for _, r := range canonicalSARIFRules {
		if !seenRule[r.id] {
			t.Errorf("missing expected rule %s (%s) in live SARIF results", r.id, r.name)
		}
	}
	if foundAuto == nil {
		t.Fatal("missing OURO-003 finding for autonomous swarm campaign")
	}
	var wantAutoProf engine.AgentProfile
	for _, p := range liveProfiles.Profiles {
		if p.CampaignID == outAuto.CampaignID {
			wantAutoProf = p
		}
	}
	if foundAuto.Properties.AutonomyScore != wantAutoProf.AutonomyScore ||
		foundAuto.Properties.Archetype != wantAutoProf.Archetype ||
		foundAuto.Properties.FrictionLevel != int(wantAutoProf.FrictionLevel) ||
		foundAuto.Properties.RecommendedTier != wantAutoProf.RecommendedTier {
		t.Fatalf("OURO-003 diverged from engine.ClassifyAgentProfiles: got=%+v want=%+v", foundAuto.Properties, wantAutoProf)
	}
	if foundKafkaProduce == nil {
		t.Fatal("missing Kafka Broker SARIF finding with URI decoy/kafka/produce")
	}
	if foundKafkaProduce.Properties.KillChainPhase != "collection" ||
		!slices.Contains(foundKafkaProduce.Properties.MITRETechniques, "T1213") ||
		!slices.Contains(foundKafkaProduce.Properties.MITRETechniques, "T1078") ||
		slices.Contains(foundKafkaProduce.Properties.MITRETechniques, "T1530") {
		t.Fatalf("unexpected Kafka SARIF finding properties: %+v", foundKafkaProduce.Properties)
	}

	// Stage 6C: Weak ETag 304 Not Modified for GET and HEAD MUST NOT increment sarifExports.
	hdr304 := auth.Clone()
	hdr304.Set("If-None-Match", headETag)
	for _, m := range []string{http.MethodGet, http.MethodHead} {
		rec304 := doGet(c, m, "/control/export/sarif.json", hdr304)
		if rec304.Code != http.StatusNotModified || rec304.Body.Len() != 0 || rec304.Header().Get("ETag") != headETag {
			t.Fatalf("%s 304 mismatch: code=%d bodyLen=%d etag=%q", m, rec304.Code, rec304.Body.Len(), rec304.Header().Get("ETag"))
		}
	}
	if c.sarifExports.Load() != 1 {
		t.Fatalf("304 Not Modified must NOT increment sarifExports, got %d", c.sarifExports.Load())
	}

	// Query-scoped ?campaign=<id> returns 200 with distinct ETag even when unfiltered ETag is sent.
	recFilt := doGet(c, http.MethodGet, "/control/export/sarif.json?campaign="+outAuto.CampaignID, hdr304)
	if recFilt.Code != http.StatusOK || recFilt.Header().Get("ETag") == headETag {
		t.Fatalf("filtered campaign mismatch: code=%d etag=%q", recFilt.Code, recFilt.Header().Get("ETag"))
	}
	if c.sarifExports.Load() != 2 {
		t.Fatalf("filtered GET 200 sarifExports=%d, want 2", c.sarifExports.Load())
	}
	filtDoc := validateConsoleSARIFStrict(t, recFilt.Body.Bytes())
	if filtDoc.Runs[0].Properties.CampaignFilter != outAuto.CampaignID || filtDoc.Runs[0].Properties.CampaignsTotal != 1 {
		t.Fatalf("unexpected filtered properties: %+v", filtDoc.Runs[0].Properties)
	}
	for _, res := range filtDoc.Runs[0].Results {
		if res.Properties.CampaignID != outAuto.CampaignID {
			t.Errorf("filtered SARIF leaked foreign campaign %q", res.Properties.CampaignID)
		}
	}
	// Matching filtered ETag returns 304 without incrementing sarifExports.
	hdrFilt304 := auth.Clone()
	hdrFilt304.Set("If-None-Match", recFilt.Header().Get("ETag"))
	if rec := doGet(c, http.MethodGet, "/control/export/sarif.json?campaign="+outAuto.CampaignID, hdrFilt304); rec.Code != http.StatusNotModified {
		t.Fatalf("expected 304 for matching filtered ETag, got %d", rec.Code)
	}
	if c.sarifExports.Load() != 2 {
		t.Fatalf("filtered 304 must NOT increment sarifExports, got %d", c.sarifExports.Load())
	}

	// New store event rotates snapStamp -> old ETag returns fresh 200.
	*now = now.Add(time.Second)
	_, err = s.Execute(engine.RequestMeta{IP: "198.51.100.205", UserAgent: "probe-4/1.0", Method: "GET", Path: "/sitemap.xml"}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/sitemap.xml")
		return engine.ActionResult{Status: 200, RouteKind: "recon_sitemap", Body: []byte("<urlset/>")}
	})
	if err != nil {
		t.Fatal(err)
	}
	recRotated := doGet(c, http.MethodGet, "/control/export/sarif.json", hdr304)
	if recRotated.Code != http.StatusOK || recRotated.Header().Get("ETag") == headETag {
		t.Fatalf("expected rotated 200 after store update: code=%d etag=%q", recRotated.Code, recRotated.Header().Get("ETag"))
	}
	if c.sarifExports.Load() != 3 {
		t.Fatalf("rotated GET 200 sarifExports=%d, want 3", c.sarifExports.Load())
	}

	// Stage 4: Dedicated zero-goroutine rate limiter (429 + Retry-After: 1; HEAD empty body; Pre-Auth still wins; 429 does NOT increment sarifExports).
	c.SetSARIFRateLimit(2, time.Minute)
	if rec := doGet(c, http.MethodHead, "/control/export/sarif.json", auth); rec.Code != http.StatusOK {
		t.Fatalf("rate-limit request 1 failed: %d", rec.Code)
	}
	if rec := doGet(c, http.MethodGet, "/control/export/sarif.json", auth); rec.Code != http.StatusOK {
		t.Fatalf("rate-limit request 2 failed: %d", rec.Code)
	}
	if c.sarifExports.Load() != 4 {
		t.Fatalf("after 1 HEAD + 1 GET, sarifExports=%d, want 4", c.sarifExports.Load())
	}
	rec429 := doGet(c, http.MethodGet, "/control/export/sarif.json", auth)
	if rec429.Code != http.StatusTooManyRequests || rec429.Header().Get("Retry-After") != "1" || !strings.Contains(rec429.Body.String(), "rate_limit_exceeded") {
		t.Fatalf("GET 429 mismatch: code=%d retry=%q body=%q", rec429.Code, rec429.Header().Get("Retry-After"), rec429.Body.String())
	}
	recHead429 := doGet(c, http.MethodHead, "/control/export/sarif.json", auth)
	if recHead429.Code != http.StatusTooManyRequests || recHead429.Header().Get("Retry-After") != "1" || recHead429.Body.Len() != 0 {
		t.Fatalf("HEAD 429 mismatch: code=%d retry=%q bodyLen=%d", recHead429.Code, recHead429.Header().Get("Retry-After"), recHead429.Body.Len())
	}
	recUnauthSat := doGet(c, http.MethodGet, "/control/export/sarif.json", nil)
	if recUnauthSat.Code != http.StatusUnauthorized || recUnauthSat.Header().Get("Retry-After") != "" {
		t.Fatalf("Pre-Auth must precede rate limit even when saturated: code=%d retry=%q", recUnauthSat.Code, recUnauthSat.Header().Get("Retry-After"))
	}
	if c.sarifExports.Load() != 4 {
		t.Fatalf("429/401 must NOT increment sarifExports, got %d", c.sarifExports.Load())
	}

	// Verify /control/metrics exposes exact sarifExports count = 4.
	mRec := doGet(c, http.MethodGet, "/control/metrics", auth)
	if mRec.Code != http.StatusOK || !strings.Contains(mRec.Body.String(), "ouroboros_sarif_exports_total 4\n") {
		t.Fatalf("metrics missing ouroboros_sarif_exports_total 4:\n%s", mRec.Body.String())
	}

	// Concurrency safety under -race.
	c.SetSARIFRateLimit(1000, time.Second)
	var wg sync.WaitGroup
	wg.Add(4)
	for g := 0; g < 4; g++ {
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				m := http.MethodGet
				if (i+id)%2 == 1 {
					m = http.MethodHead
				}
				rec := doGet(c, m, "/control/export/sarif.json", auth)
				if rec.Code != http.StatusOK {
					t.Errorf("concurrent %s /control/export/sarif.json failed: %d", m, rec.Code)
				}
			}
		}(g)
	}
	wg.Wait()
	if got := c.sarifExports.Load(); got != 24 {
		t.Fatalf("after 20 concurrent GET + 20 concurrent HEAD, sarifExports=%d, want 24", got)
	}
}

func TestSARIFRedactionPathSafetyTruncationAndARTEXCalibration(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 22, 30, 0, 0, time.UTC)

	// 1. Path traversal sanitization & credential redaction in message.text.
	snapSec := engine.Snapshot{
		At:      t0,
		Started: t0.Add(-time.Minute),
		Active: []engine.CampaignSummary{
			{ID: "camp-sec", Start: t0, Last: t0, State: "active", WorkerCount: 1, Probes: 1},
		},
		Events: []engine.Event{
			{
				Seq: 1, At: t0, CampaignID: "camp-sec", WorkerID: "w-1", IP: "198.51.100.55",
				Method: "GET", Path: "http://evil.invalid/../../etc/passwd?token=raw#frag\x00\n",
				RouteKind: "catch_all", Signals: []string{engine.SignalExploitProbeCaptured},
			},
		},
		Signals: engine.SignalFeed{
			Items: []engine.Signal{
				{
					Seq: 1, EventSeq: 1, At: t0, CampaignID: "camp-sec", WorkerID: "w-1", IP: "198.51.100.55",
					Rule: engine.SignalExploitProbeCaptured, Severity: engine.SeverityMedium,
					Summary: "Probe failed password=SuperSecret123! Bearer eyJhbGciOiJIUzI1NiJ9.secret sasl_password=KafkaRawPass99\x00\r\n",
				},
			},
		},
	}
	rawSec, countSec, err := RenderSARIFFromSnapshot(snapSec, "")
	if err != nil {
		t.Fatalf("RenderSARIFFromSnapshot(sec): %v", err)
	}
	if countSec == 0 {
		t.Fatal("expected findings for security redaction test")
	}
	for _, secret := range []string{"SuperSecret123!", "eyJhbGciOiJIUzI1NiJ9.secret", "KafkaRawPass99", ".."} {
		if bytes.Contains(rawSec, []byte(secret)) {
			t.Fatalf("SARIF leaked secret or traversal %q:\n%s", secret, string(rawSec))
		}
	}
	if !bytes.Contains(rawSec, []byte("[REDACTED]")) {
		t.Fatalf("expected [REDACTED] marker in SARIF output:\n%s", string(rawSec))
	}
	validateConsoleSARIFStrict(t, rawSec)

	// 2. MaxSARIFResults = 1024 truncation cap + deterministic byte-for-byte output.
	manyEvents := make([]engine.Event, 0, MaxSARIFResults+40)
	manyCamps := make([]engine.CampaignSummary, 0, MaxSARIFResults+40)
	for i := 0; i < MaxSARIFResults+40; i++ {
		cid := fmt.Sprintf("camp-%04d", i)
		manyCamps = append(manyCamps, engine.CampaignSummary{ID: cid, Start: t0, Last: t0, State: "active", WorkerCount: 1, Probes: 1})
		manyEvents = append(manyEvents, engine.Event{
			Seq: uint64(i + 1), At: t0, CampaignID: cid, WorkerID: "w1", IP: "203.0.113.10",
			Method: "KAFKA", Path: fmt.Sprintf("/kafka/fetch/%d", i), RouteKind: "kafka_decoy",
			Signals: []string{engine.SignalExploitProbeCaptured},
		})
	}
	snapMany := engine.Snapshot{At: t0, Started: t0, Active: manyCamps, Events: manyEvents}
	rawA, countA, err := RenderSARIFFromSnapshot(snapMany, "")
	if err != nil {
		t.Fatalf("RenderSARIFFromSnapshot(many A): %v", err)
	}
	rawB, countB, err := RenderSARIFFromSnapshot(snapMany, "")
	if err != nil {
		t.Fatalf("RenderSARIFFromSnapshot(many B): %v", err)
	}
	if countA != MaxSARIFResults || countB != MaxSARIFResults || !bytes.Equal(rawA, rawB) {
		t.Fatalf("truncation or determinism failed: countA=%d countB=%d equal=%v", countA, countB, bytes.Equal(rawA, rawB))
	}
	docMany := validateConsoleSARIFStrict(t, rawA)
	if !docMany.Runs[0].Properties.Truncated {
		t.Fatal("expected truncated=true when results exceed MaxSARIFResults")
	}

	// 3. Offline ARTEX 16-step replay calibration: ARTEX-01 triggers OURO-003, SCAN-02 does not.
	demo, err := replay.Build()
	if err != nil {
		t.Fatalf("replay.Build: %v", err)
	}
	lastFrame := demo.Frames[len(demo.Frames)-1]
	demoRaw, demoCount, err := RenderSARIFFromSnapshot(lastFrame, "")
	if err != nil {
		t.Fatalf("RenderSARIFFromSnapshot(ARTEX): %v", err)
	}
	if demoCount == 0 {
		t.Fatal("expected findings for ARTEX 16-step replay")
	}
	demoDoc := validateConsoleSARIFStrict(t, demoRaw)
	var artexAuto, scanAuto bool
	for _, res := range demoDoc.Runs[0].Results {
		if res.RuleID == "OURO-003" {
			if res.Properties.CampaignID == "ARTEX-01" {
				artexAuto = true
			}
			if res.Properties.CampaignID == "SCAN-02" {
				scanAuto = true
			}
		}
	}
	if !artexAuto || scanAuto {
		t.Fatalf("ARTEX replay OURO-003 calibration mismatch: artexAuto=%v scanAuto=%v", artexAuto, scanAuto)
	}
}

func TestSARIFv80NATSAndRegistryClassification(t *testing.T) {
	if SARIFProductVersion != "v8.1.0" || SARIFSemanticVersion != "8.1.0" {
		t.Fatalf("unexpected SARIF versions: product=%q semver=%q, want v8.1.0 / 8.1.0", SARIFProductVersion, SARIFSemanticVersion)
	}

	t0 := time.Date(2026, 12, 31, 17, 0, 0, 0, time.UTC)
	sampleDigest := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	snap := engine.Snapshot{
		At:      t0.Add(2 * time.Second),
		Started: t0.Add(-time.Minute),
		Active: []engine.CampaignSummary{
			{ID: "camp-nats-wire", Start: t0, Last: t0, State: "active", WorkerCount: 1, Probes: 1},
			{ID: "camp-reg-cloud", Start: t0, Last: t0.Add(time.Second), State: "active", WorkerCount: 1, Probes: 1},
			{ID: "camp-legacy-v2", Start: t0, Last: t0.Add(2 * time.Second), State: "active", WorkerCount: 1, Probes: 1},
		},
		Events: []engine.Event{
			{
				Seq: 1, At: t0, CampaignID: "camp-nats-wire", WorkerID: "w-nats-1", IP: "203.0.113.210",
				UserAgent: "nats-client/nats.go-1.37", Method: "NATS", Path: "/nats/sub", RouteKind: "nats_decoy",
				Depth: 1, Status: 200, Bytes: 512,
			},
			{
				Seq: 2, At: t0.Add(time.Second), CampaignID: "camp-reg-cloud", WorkerID: "w-reg-1", IP: "198.51.100.211",
				UserAgent: "docker/26.1.4", Method: "GET", Path: "/v2/acme/auth-service/blobs/" + sampleDigest, RouteKind: "registry_blob_layer",
				Depth: 1, Status: 200, Bytes: 768,
			},
			{
				Seq: 3, At: t0.Add(2 * time.Second), CampaignID: "camp-legacy-v2", WorkerID: "w-leg-1", IP: "192.0.2.212",
				UserAgent: "docker/26.1.4", Method: "GET", Path: "/v2/_catalog", RouteKind: "container_api_registry_catalog",
				Depth: 1, Status: 200, Bytes: 256,
			},
		},
	}

	raw, count, err := RenderSARIFFromSnapshot(snap, "")
	if err != nil {
		t.Fatalf("RenderSARIFFromSnapshot: %v", err)
	}
	if count < 3 {
		t.Fatalf("expected >= 3 SARIF findings, got %d", count)
	}
	doc := validateConsoleSARIFStrict(t, raw)
	run := doc.Runs[0]
	if run.Tool.Driver.Version != "v8.1.0" || run.Tool.Driver.SemanticVersion != "8.1.0" {
		t.Fatalf("driver version=%q semver=%q, want v8.1.0 / 8.1.0", run.Tool.Driver.Version, run.Tool.Driver.SemanticVersion)
	}
	if len(run.Taxonomies[0].Taxa) != 14 {
		t.Fatalf("taxa len=%d, want 14 (frozen MITRE catalog)", len(run.Taxonomies[0].Taxa))
	}

	var natsRes, regRes, legRes *SARIFResult
	for i := range run.Results {
		r := &run.Results[i]
		switch r.Properties.CampaignID {
		case "camp-nats-wire":
			natsRes = r
		case "camp-reg-cloud":
			regRes = r
		case "camp-legacy-v2":
			legRes = r
		}
	}
	if natsRes == nil || regRes == nil || legRes == nil {
		t.Fatalf("missing expected findings: nats=%v reg=%v leg=%v", natsRes != nil, regRes != nil, legRes != nil)
	}
	if natsRes.Properties.Protocol != "nats" || natsRes.Properties.Archetype != "data_exfil_wire_scanner" ||
		natsRes.Properties.KillChainPhase != "collection" ||
		natsRes.Locations[0].PhysicalLocation.ArtifactLocation.URI != "decoy/nats/sub" ||
		!slices.Contains(natsRes.Properties.MITRETechniques, "T1213") || slices.Contains(natsRes.Properties.MITRETechniques, "T1530") {
		t.Errorf("unexpected NATS SARIF result: %+v", natsRes)
	}
	if regRes.Properties.Protocol != "registry" || regRes.Properties.Archetype != "cloud_lateral_mover" ||
		regRes.Properties.KillChainPhase != "collection" ||
		!strings.HasPrefix(regRes.Locations[0].PhysicalLocation.ArtifactLocation.URI, "decoy/registry/v2/acme/auth-service/blobs/") ||
		!slices.Contains(regRes.Properties.MITRETechniques, "T1530") ||
		!slices.Contains(regRes.Properties.MITRETechniques, "T1213") ||
		slices.Contains(regRes.Properties.MITRETechniques, "T1610") {
		t.Errorf("unexpected Registry SARIF result: %+v", regRes)
	}
	if legRes.Properties.Protocol != "container_api" ||
		!slices.Contains(legRes.Properties.MITRETechniques, "T1610") ||
		slices.Contains(legRes.Properties.MITRETechniques, "T1530") ||
		slices.Contains(legRes.Properties.MITRETechniques, "T1213") {
		t.Errorf("legacy container_api_registry_catalog regressed: %+v", legRes)
	}
}

func TestSARIFv81ModbusClassification(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 18, 30, 0, 0, time.UTC)
	snap := engine.Snapshot{
		At:      t0.Add(2 * time.Second),
		Started: t0.Add(-time.Minute),
		Active: []engine.CampaignSummary{
			{ID: "camp-modbus-write", Start: t0, Last: t0, State: "active", WorkerCount: 1, Probes: 1},
			{ID: "camp-modbus-devid", Start: t0, Last: t0.Add(time.Second), State: "active", WorkerCount: 1, Probes: 1},
		},
		Events: []engine.Event{
			{
				Seq: 1, At: t0, CampaignID: "camp-modbus-write", WorkerID: "w-mb-1", IP: "203.0.113.240",
				UserAgent: "modbus-client/unit-1", Method: "MODBUS", Path: "/modbus/write", RouteKind: "modbus_decoy",
				Depth: 1, Status: 200, Bytes: 256,
			},
			{
				Seq: 2, At: t0.Add(time.Second), CampaignID: "camp-modbus-devid", WorkerID: "w-mb-2", IP: "203.0.113.241",
				UserAgent: "modbus-client/unit-2", Method: "MODBUS", Path: "/modbus/device-id", RouteKind: "modbus_decoy",
				Depth: 1, Status: 200, Bytes: 192,
			},
		},
	}

	raw, count, err := RenderSARIFFromSnapshot(snap, "")
	if err != nil {
		t.Fatalf("RenderSARIFFromSnapshot(modbus): %v", err)
	}
	if count < 2 {
		t.Fatalf("expected >= 2 SARIF findings for Modbus, got %d", count)
	}
	doc := validateConsoleSARIFStrict(t, raw)
	run := doc.Runs[0]

	var writeRes, devRes *SARIFResult
	for i := range run.Results {
		r := &run.Results[i]
		switch r.Properties.CampaignID {
		case "camp-modbus-write":
			writeRes = r
		case "camp-modbus-devid":
			devRes = r
		}
	}
	if writeRes == nil || devRes == nil {
		t.Fatalf("missing Modbus SARIF results: write=%v devid=%v", writeRes != nil, devRes != nil)
	}
	forbidden := []string{"T1530", "T1610", "T1021.004", "T1048.003", "T1071.003", "T1087.002", "T1555.006"}
	if writeRes.Properties.Protocol != "modbus" || writeRes.Properties.Archetype != "data_exfil_wire_scanner" ||
		writeRes.Properties.KillChainPhase != "collection" ||
		writeRes.Locations[0].PhysicalLocation.ArtifactLocation.URI != "decoy/modbus/write" ||
		!slices.Contains(writeRes.Properties.MITRETechniques, "T1213") ||
		!slices.Contains(writeRes.Properties.MITRETechniques, "T1190") {
		t.Errorf("unexpected Modbus write SARIF result: %+v", writeRes)
	}
	if devRes.Properties.Protocol != "modbus" || devRes.Properties.Archetype != "data_exfil_wire_scanner" ||
		devRes.Properties.KillChainPhase != "collection" ||
		devRes.Locations[0].PhysicalLocation.ArtifactLocation.URI != "decoy/modbus/device-id" ||
		!slices.Contains(devRes.Properties.MITRETechniques, "T1213") ||
		!slices.Contains(devRes.Properties.MITRETechniques, "T1592") {
		t.Errorf("unexpected Modbus device-id SARIF result: %+v", devRes)
	}
	for _, bad := range forbidden {
		if slices.Contains(writeRes.Properties.MITRETechniques, bad) {
			t.Errorf("Modbus write SARIF unexpectedly included %s: %v", bad, writeRes.Properties.MITRETechniques)
		}
		if slices.Contains(devRes.Properties.MITRETechniques, bad) {
			t.Errorf("Modbus device-id SARIF unexpectedly included %s: %v", bad, devRes.Properties.MITRETechniques)
		}
	}
}
