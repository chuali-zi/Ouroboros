package console

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/replay"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const testKey = "only-tests-not-a-secret-000000000000000000000"
const consoleHost = "127.0.0.1:12345"

func newTestConsole(t testing.TB) (*Console, *engine.Store, *time.Time) {
	t.Helper()
	now := time.Date(2026, 12, 28, 8, 0, 0, 0, time.UTC)
	w, err := scene.Compile(config.Default)
	if err != nil {
		t.Fatal(err)
	}
	store, err := engine.New(w, engine.Defaults(), engine.Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("console-test-secret-0123456789ab"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	c, err := New(store, "http://127.0.0.1:12344/", testKey, "v1.0.0-test")
	if err != nil {
		t.Fatal(err)
	}
	return c, store, &now
}

func doGet(c *Console, method, path string, h http.Header) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.Host = consoleHost
	if h != nil {
		req.Header = h.Clone()
	}
	rec := httptest.NewRecorder()
	c.ServeHTTP(rec, req)
	return rec
}

func TestConsoleAuthCSPAndBoundaries(t *testing.T) {
	c, _, _ := newTestConsole(t)
	auth := http.Header{"Authorization": {"Bearer " + testKey}}
	for _, tc := range []struct {
		method, path string
		hdr          http.Header
		want         int
	}{
		{"GET", "/control/snapshot", nil, 401},
		{"GET", "/control/snapshot?key=bad", auth, 400},
		{"GET", "/control/snapshot?", auth, 400},
		{"POST", "/control/snapshot", auth, 405},
		{"GET", "/control/snapshot", http.Header{"Authorization": {testKey}}, 401},
		{"GET", "/control/snapshot", http.Header{"Authorization": {"Bearer " + testKey, "Bearer " + testKey}}, 401},
		{"GET", "/control/snapshot", http.Header{"Authorization": {"Bearer " + testKey}, "Origin": {"http://evil.invalid"}}, 403},
		{"GET", "/control/snapshot", http.Header{"Authorization": {"Bearer " + testKey}, "Sec-Fetch-Site": {"cross-site"}}, 403},
		{"GET", "/control/snapshot", http.Header{"Authorization": {"Bearer " + testKey}, "Origin": {"http://" + consoleHost}}, 200},
		{"GET", "/nonexistent", auth, 404},
	} {
		rec := doGet(c, tc.method, tc.path, tc.hdr)
		if rec.Code != tc.want {
			t.Errorf("%s %s: got %d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
		if strings.Contains(rec.Body.String(), testKey) {
			t.Errorf("%s %s leaked bearer key", tc.method, tc.path)
		}
		if rec.Code != 200 && rec.Header().Get("ETag") != "" {
			t.Errorf("%s %s disclosed ETag before auth/success", tc.method, tc.path)
		}
	}

	// Verify static shell CSP sha256 matches embedded app.js and embeds ARTEX-01 without leaking live data or key.
	home := doGet(c, "GET", "/", nil)
	h := sha256.Sum256(script)
	wantHash := "'sha256-" + base64.StdEncoding.EncodeToString(h[:]) + "'"
	if home.Code != 200 || !strings.Contains(home.Header().Get("Content-Security-Policy"), wantHash) {
		t.Fatalf("unexpected CSP header: %q", home.Header().Get("Content-Security-Policy"))
	}
	body := home.Body.String()
	if strings.Contains(body, testKey) || strings.Contains(body, "@@") || !strings.Contains(body, "ARTEX-01") || !strings.Contains(body, "SCAN-02") {
		t.Fatal("static shell missing replay data or contains template/key leakage")
	}
	if !strings.Contains(body, "OUROBOROS v8.1") || strings.Contains(body, "OUROBOROS v8.0") || strings.Contains(body, "OUROBOROS v7.3") || strings.Contains(body, "OUROBOROS v7.2") || strings.Contains(body, "OUROBOROS v7.1") || strings.Contains(body, "OUROBOROS v7.0") || strings.Contains(body, "OUROBOROS v6.4") || strings.Contains(body, "OUROBOROS v6.3") {
		t.Fatal("static shell missing OUROBOROS v8.1 or retains stale v8.0/v7.x/v6.x version")
	}
	pageText := string(page)
	pageLower := strings.ToLower(pageText)
	for _, forbidden := range []string{"onclick=", "onchange=", "oninput=", "onsubmit=", "onerror=", "onload=", "onfocus=", "onblur=", "onkeydown=", "onkeyup=", "onmouseover=", "style=", "http://", "https://", "<foreignobject", "<image"} {
		if strings.Contains(pageLower, forbidden) {
			t.Fatalf("page.html violates strict CSP/offline invariant (%q found)", forbidden)
		}
	}
	// Reject any inline HTML event handler attribute (on*=) in page.html.
	for i := 0; i+4 < len(pageLower); i++ {
		if (pageLower[i] == ' ' || pageLower[i] == '\t' || pageLower[i] == '\n') && pageLower[i+1] == 'o' && pageLower[i+2] == 'n' {
			j := i + 3
			for j < len(pageLower) && pageLower[j] >= 'a' && pageLower[j] <= 'z' {
				j++
			}
			if j > i+3 && j < len(pageLower) && pageLower[j] == '=' {
				t.Fatalf("page.html violates strict CSP invariant (inline handler %q found)", pageLower[i+1:j+1])
			}
		}
	}
	for _, mustPage := range []string{
		`id="attackGraphSvg"`,
		`id="agViewport"`,
		`data-to="graph"`,
		`data-to="timeline"`,
		`id="timeline"`,
		`id="tlCampaign"`,
		`id="tlLimit"`,
		`id="tlPhaseStrip"`,
		`id="tlLineageGrid"`,
		`id="tlEventRows"`,
		`data-to="cluster"`,
		`id="cluster"`,
		`id="clusterPeersRows"`,
		`id="clusterBundleGrid"`,
		`id="openTaxii"`,
		`id="taxiiDrawer"`,
		`id="taxiiSummary"`,
		`id="taxiiPre"`,
		`id="exportEvidence"`,
		`下载取证包 (.tar.gz)`,
		`id="exportSARIF"`,
		`导出 SARIF 2.1.0`,
		`id="exportNavigator"`,
		`导出 ATT&amp;CK Navigator`,
		`id="openMitigations"`,
		`id="mitigationDrawer"`,
		`id="mitigationFormat"`,
		`id="mitigationRefresh"`,
		`id="mitigationCopy"`,
		`id="mitigationDownload"`,
		`id="mitigationClose"`,
		`id="mitigationSummary"`,
		`id="mitigationPre"`,
		`id="siemStatusPanel"`,
		`id="siemStateBadge"`,
		`id="siemTargetMeta"`,
		`id="siemRefresh"`,
		`id="siemStatsGrid"`,
		`id="agentProfilerPanel"`,
		`id="apStateBadge"`,
		`id="apMetaText"`,
		`id="apRefresh"`,
		`id="apStatus"`,
		`id="apSummaryGrid"`,
		`id="apList"`,
		"<title>衔尾蛇 · 主动防御观测台 · OUROBOROS v8.1</title>",
		"<span>OUROBOROS v8.1 · 主动防御循环蜜罐只读观测台</span>",
	} {
		if !strings.Contains(pageText, mustPage) {
			t.Fatalf("page.html missing expected v8.1 marker %q", mustPage)
		}
	}
	styleText := string(style)
	for i := 0; i <= 10; i++ {
		wantCls := fmt.Sprintf(".apW%d{width:%d%%}", i, i*10)
		if !strings.Contains(styleText, wantCls) {
			t.Fatalf("style.css missing quantized agent profiler width class %q", wantCls)
		}
	}
	scriptText := string(script)
	if strings.Contains(scriptText, "76 族 / 82 序列") || strings.Contains(scriptText, "74 族 / 80 序列") || strings.Contains(scriptText, "72 族 / 78 序列") || strings.Contains(scriptText, "70 族 / 76 序列") || strings.Contains(scriptText, "68 族 / 74 序列") || strings.Contains(scriptText, "65 族 / 71 序列") || strings.Contains(scriptText, "63 族 / 69 序列") || strings.Contains(scriptText, "62 族 / 68 序列") || strings.Contains(scriptText, "60 族 / 66 序列") {
		t.Fatal("app.js still contains stale OpenMetrics family/series count")
	}
	if strings.Contains(scriptText, "json.schemastore.org") {
		t.Fatal("app.js must not embed external SARIF $schema URL")
	}
	for _, mustHave := range []string{
		"/control/verdicts/stream",
		"/control/attack-graph",
		"/control/timeline",
		"/control/cluster",
		"/control/taxii2/",
		"/control/incident-bundle.tar.gz",
		"/control/export/sarif.json",
		"/control/export/attack-navigator.json",
		"/control/mitigations",
		"/control/agent-profiles",
		"ouroboros-evidence-v1",
		"ouroboros-sarif-v1",
		"ouroboros-attack-navigator-v1",
		"ouroboros-agent-profile-v1",
		"X-Ouroboros-Evidence-SHA256",
		"X-Ouroboros-Evidence-Signed",
		"X-Ouroboros-Evidence-Bundle-ID",
		"X-Ouroboros-SARIF-Results",
		"X-Ouroboros-Navigator-Techniques",
		"X-Ouroboros-Mitigation-Format",
		"X-Ouroboros-Mitigation-Rules",
		"X-Ouroboros-Autonomous-Agents",
		"exportEvidence",
		"exportSARIF",
		"exportNavigator",
		"openMitigations",
		"mitigationDrawer",
		"mitigationFormat",
		"mitigationSummary",
		"mitigationPre",
		"siemStatusPanel",
		"siemStateBadge",
		"siemTargetMeta",
		"siemRefresh",
		"siemStatsGrid",
		"agentProfilerPanel",
		"apStateBadge",
		"apMetaText",
		"apRefresh",
		"apStatus",
		"apSummaryGrid",
		"apList",
		"buildAgentProfilesFromSnapshotJS",
		"application/taxii+json;version=2.1",
		"ouroboros-cluster-v1",
		"ouroboros-timeline-v1",
		"/control/export/stix21",
		"/control/export/sigma",
		"/control/export/iocs.json",
		"/control/export/iocs.csv",
		"/control/metrics",
		`const SVG_NS = "http://www.w3.org/2000/svg"`,
		"createElementNS",
		"replaceChildren",
		"buildAttackGraphFromSnapshotJS",
		"buildTimelineFromSnapshotJS",
		"DNS OOB Canary",
		"SMTP / ESMTP 中继",
		"smtp_probes",
		"smtp_decoy",
		"MySQL v10 诱饵",
		"mysql_probes",
		"mysql_decoy",
		"LDAPv3 目录诱饵",
		"ldap_probes",
		"ldap_decoy",
		"Memcached 缓存诱饵",
		"memcached_probes",
		"memcached_decoy",
		"AMQP / RabbitMQ 诱饵",
		"amqp_probes",
		"amqp_decoy",
		"gRPC / HTTP/2 诱饵",
		"grpc_probes",
		"grpc_decoy",
		"MQTT 3.1.1 IoT 诱饵",
		"mqtt_probes",
		"mqtt_decoy",
		"SOCKS5 内网代理诱饵",
		"socks_probes",
		"socks_decoy",
		"MongoDB 线缆诱饵",
		"mongo_probes",
		"mongo_decoy",
		"Kafka Broker 线缆诱饵",
		"kafka_probes",
		"kafka_decoy",
		"NATS 消息总线诱饵",
		"nats_probes",
		"nats_decoy",
		"Modbus-TCP 工控诱饵",
		"modbus_probes",
		"modbus_decoy",
		"OCI 镜像仓库 v2 诱饵",
		"registry_probes",
		"registry_",
		"AI Agent 认知陷阱",
		"agent_trap_probes",
		"agent_trap_",
		"Search / ES 集群诱饵",
		"search_probes",
		"search_",
		"- amqpProbes - searchProbes - grpcProbes - mqttProbes - agentTrapProbes - socksProbes - mongoProbes - kafkaProbes - natsProbes - modbusProbes",
		"- containerAPIProbes - registryProbes - secretsPlaneProbes",
		"Docker / OCI 容器 API",
		"container_api_probes",
		"container_api_",
		"云密钥面 (Vault/Consul/etcd)",
		"vault_probes",
		"consul_probes",
		"etcd_probes",
		"vault_",
		"consul_",
		"etcd_",
		"WebSocket 双向诱饵",
		"TLS JA4 指纹",
		"websocket_sessions",
		"tls_fingerprints",
		"log_rotations",
		"c.ja4s",
		"ws_decoy",
		"AI Gateway / RAG",
		"联邦裁决同步",
		"78 族 / 84 序列",
		`version: "v8.1.0"`,
		"T1530",
		"AG_SEARCH_RESERVED",
		"agIsSearchPath",
		"agIsAgentTrapPath",
		"agIsRegistryPath",
		"amqp-client/",
		"grpc-client/",
		"mqtt-client/",
		"socks5-client/",
		"mongo-client/",
		"kafka-client/",
		"nats-client/",
		"modbus-client/",
		"/socks5/imds",
		"/modbus/device-id",
		"/modbus/write",
		`grpc: "gRPC / HTTP/2"`,
		`mqtt: "MQTT 3.1.1 IoT"`,
		`socks5: "SOCKS5 Pivot"`,
		`mongodb: "MongoDB Wire"`,
		`kafka: "Kafka Broker"`,
		`nats: "NATS Messaging"`,
		`modbus: "Modbus-TCP ICS/OT"`,
		`registry: "OCI Registry v2"`,
		`agent_trap: "AI Agent Trap"`,
		`c === "grpc"`,
		`c === "mqtt"`,
		`c === "mongodb"`,
		`c === "kafka"`,
		`c === "nats"`,
		`c === "modbus"`,
		`c === "registry"`,
		`c === "agent_trap"`,
		"v.federated",
		`c === "canary"`,
		`canary: "Canary Decoy"`,
		`by("metricsPre").textContent`,
	} {
		if !strings.Contains(scriptText, mustHave) {
			t.Fatalf("app.js missing expected v8.1 feature marker %q", mustHave)
		}
	}
	// Verify protoCards defines exactly 27 cards in v8.1.
	pcStart := strings.Index(scriptText, "const protoCards = [")
	pcEnd := -1
	if pcStart >= 0 {
		pcEnd = strings.Index(scriptText[pcStart:], " ];")
	}
	if pcStart < 0 || pcEnd < 0 {
		t.Fatal("app.js missing protoCards array")
	}
	protoCardCount := strings.Count(scriptText[pcStart:pcStart+pcEnd], "\n  [")
	if protoCardCount != 27 {
		t.Fatalf("app.js protoCards count=%d, want 27", protoCardCount)
	}
	assertNoJSInlineHandler := func(modName, block string) {
		t.Helper()
		for i := 0; i+4 < len(block); i++ {
			if block[i] == '.' && block[i+1] == 'o' && block[i+2] == 'n' {
				j := i + 3
				for j < len(block) && block[j] >= 'a' && block[j] <= 'z' {
					j++
				}
				k := j
				for k < len(block) && (block[k] == ' ' || block[k] == '\t') {
					k++
				}
				if j > i+3 && k < len(block) && block[k] == '=' && (k+1 >= len(block) || block[k+1] != '=') {
					t.Fatalf("app.js %s violates XSS/CSP invariant (inline DOM handler %q found)", modName, block[i:k+1])
				}
			}
		}
	}
	// Verify the Attack Graph module in app.js strictly obeys zero-innerHTML / zero-el.style / zero-foreignObject / zero-.on*= invariants.
	const agStart = "// === BEGIN ATTACK GRAPH MODULE ==="
	const agEnd = "// === END ATTACK GRAPH MODULE ==="
	sIdx := strings.Index(scriptText, agStart)
	eIdx := strings.Index(scriptText, agEnd)
	if sIdx < 0 || eIdx <= sIdx {
		t.Fatal("app.js missing Attack Graph module delimiters")
	}
	agBlock := scriptText[sIdx:eIdx]
	for _, forbidden := range []string{"innerHTML", ".style.", "foreignObject", "<image", ".onclick", ".onchange", ".oninput", ".onsubmit"} {
		if strings.Contains(agBlock, forbidden) {
			t.Fatalf("app.js Attack Graph module violates XSS/CSP invariant (%q found)", forbidden)
		}
	}
	assertNoJSInlineHandler("Attack Graph module", agBlock)
	// Verify the Cluster Plane module in app.js strictly obeys zero-innerHTML / zero-.style. / zero-inline-handler invariants.
	const clStart = "// === BEGIN CLUSTER PLANE MODULE ==="
	const clEnd = "// === END CLUSTER PLANE MODULE ==="
	csIdx := strings.Index(scriptText, clStart)
	ceIdx := strings.Index(scriptText, clEnd)
	if csIdx < 0 || ceIdx <= csIdx {
		t.Fatal("app.js missing Cluster Plane module delimiters")
	}
	clBlock := scriptText[csIdx:ceIdx]
	for _, forbidden := range []string{"innerHTML", ".style.", "foreignObject", "<image", ".onclick", ".onchange", ".oninput", ".onsubmit"} {
		if strings.Contains(clBlock, forbidden) {
			t.Fatalf("app.js Cluster Plane module violates XSS/CSP invariant (%q found)", forbidden)
		}
	}
	assertNoJSInlineHandler("Cluster Plane module", clBlock)
	for _, mustDOM := range []string{"createElement", "textContent", "replaceChildren", "addEventListener"} {
		if !strings.Contains(clBlock, mustDOM) {
			t.Fatalf("app.js Cluster Plane module missing safe DOM primitive %q", mustDOM)
		}
	}
	// Verify the TAXII 2.1 module in app.js strictly obeys zero-innerHTML / zero-.style. / zero-inline-handler invariants.
	const txStart = "// === BEGIN TAXII 2.1 MODULE ==="
	const txEnd = "// === END TAXII 2.1 MODULE ==="
	tsIdx := strings.Index(scriptText, txStart)
	teIdx := strings.Index(scriptText, txEnd)
	if tsIdx < 0 || teIdx <= tsIdx {
		t.Fatal("app.js missing TAXII 2.1 module delimiters")
	}
	txBlock := scriptText[tsIdx:teIdx]
	for _, forbidden := range []string{"innerHTML", ".style.", "foreignObject", "<image", ".onclick", ".onchange", ".oninput", ".onsubmit"} {
		if strings.Contains(txBlock, forbidden) {
			t.Fatalf("app.js TAXII 2.1 module violates XSS/CSP invariant (%q found)", forbidden)
		}
	}
	assertNoJSInlineHandler("TAXII 2.1 module", txBlock)
	for _, mustDOM := range []string{"createElement", "textContent", "replaceChildren", "addEventListener"} {
		if !strings.Contains(txBlock, mustDOM) {
			t.Fatalf("app.js TAXII 2.1 module missing safe DOM primitive %q", mustDOM)
		}
	}
	// Verify the Timeline module in app.js strictly obeys zero-innerHTML / zero-.style. / zero-inline-handler invariants.
	const tlStart = "// === BEGIN TIMELINE MODULE ==="
	const tlEnd = "// === END TIMELINE MODULE ==="
	tlSIdx := strings.Index(scriptText, tlStart)
	tlEIdx := strings.Index(scriptText, tlEnd)
	if tlSIdx < 0 || tlEIdx <= tlSIdx {
		t.Fatal("app.js missing Timeline module delimiters")
	}
	tlBlock := scriptText[tlSIdx:tlEIdx]
	for _, forbidden := range []string{"innerHTML", ".style.", "foreignObject", "<image", ".onclick", ".onchange", ".oninput", ".onsubmit"} {
		if strings.Contains(tlBlock, forbidden) {
			t.Fatalf("app.js Timeline module violates XSS/CSP invariant (%q found)", forbidden)
		}
	}
	assertNoJSInlineHandler("Timeline module", tlBlock)
	for _, mustDOM := range []string{"createElement", "textContent", "replaceChildren", "addEventListener"} {
		if !strings.Contains(tlBlock, mustDOM) {
			t.Fatalf("app.js Timeline module missing safe DOM primitive %q", mustDOM)
		}
	}
	// Verify the Evidence & SIEM module (5th CSP-audited section, hosting #exportSARIF and #exportNavigator) strictly obeys zero-innerHTML / zero-.style. / zero-inline-handler invariants.
	const evStart = "// === BEGIN EVIDENCE & SIEM MODULE ==="
	const evEnd = "// === END EVIDENCE & SIEM MODULE ==="
	evSIdx := strings.Index(scriptText, evStart)
	evEIdx := strings.Index(scriptText, evEnd)
	if evSIdx < 0 || evEIdx <= evSIdx {
		t.Fatal("app.js missing Evidence & SIEM module delimiters")
	}
	evBlock := scriptText[evSIdx:evEIdx]
	for _, forbidden := range []string{"innerHTML", ".style.", "foreignObject", "<image", ".onclick", ".onchange", ".oninput", ".onsubmit", "http://", "https://"} {
		if strings.Contains(evBlock, forbidden) {
			t.Fatalf("app.js Evidence & SIEM module violates XSS/CSP invariant (%q found)", forbidden)
		}
	}
	assertNoJSInlineHandler("Evidence & SIEM module", evBlock)
	for _, mustDOM := range []string{"createElement", "textContent", "replaceChildren", "addEventListener", "URL.createObjectURL", "response.blob()", "exportSARIF", "exportSARIFReport", "/control/export/sarif.json", "X-Ouroboros-SARIF-Results", "exportNavigator", "exportAttackNavigator", "/control/export/attack-navigator.json", "X-Ouroboros-Navigator-Techniques"} {
		if !strings.Contains(evBlock, mustDOM) {
			t.Fatalf("app.js Evidence & SIEM module missing safe DOM/download primitive %q", mustDOM)
		}
	}
	// Verify the Mitigation Export module (6th CSP-audited section) strictly obeys zero-innerHTML / zero-.style. / zero-inline-handler invariants.
	const mgStart = "// === BEGIN MITIGATION EXPORT MODULE ==="
	const mgEnd = "// === END MITIGATION EXPORT MODULE ==="
	mgSIdx := strings.Index(scriptText, mgStart)
	mgEIdx := strings.Index(scriptText, mgEnd)
	if mgSIdx < 0 || mgEIdx <= mgSIdx {
		t.Fatal("app.js missing Mitigation Export module delimiters")
	}
	mgBlock := scriptText[mgSIdx:mgEIdx]
	for _, forbidden := range []string{"innerHTML", ".style.", "foreignObject", "<image", ".onclick", ".onchange", ".oninput", ".onsubmit"} {
		if strings.Contains(mgBlock, forbidden) {
			t.Fatalf("app.js Mitigation Export module violates XSS/CSP invariant (%q found)", forbidden)
		}
	}
	assertNoJSInlineHandler("Mitigation Export module", mgBlock)
	for _, mustDOM := range []string{"createElement", "textContent", "replaceChildren", "addEventListener", "URL.createObjectURL", "new Blob"} {
		if !strings.Contains(mgBlock, mustDOM) {
			t.Fatalf("app.js Mitigation Export module missing safe DOM/download primitive %q", mustDOM)
		}
	}
	// Verify the Agent Profiler module (7th CSP-audited section) strictly obeys zero-innerHTML / zero-.style. / zero-inline-handler invariants.
	const apStart = "// === BEGIN AGENT PROFILER MODULE ==="
	const apEnd = "// === END AGENT PROFILER MODULE ==="
	apSIdx := strings.Index(scriptText, apStart)
	apEIdx := strings.Index(scriptText, apEnd)
	if apSIdx < 0 || apEIdx <= apSIdx {
		t.Fatal("app.js missing Agent Profiler module delimiters")
	}
	apBlock := scriptText[apSIdx:apEIdx]
	for _, forbidden := range []string{"innerHTML", ".style.", "foreignObject", "<image", ".onclick", ".onchange", ".oninput", ".onsubmit"} {
		if strings.Contains(apBlock, forbidden) {
			t.Fatalf("app.js Agent Profiler module violates XSS/CSP invariant (%q found)", forbidden)
		}
	}
	assertNoJSInlineHandler("Agent Profiler module", apBlock)
	for _, mustDOM := range []string{"createElement", "textContent", "replaceChildren", "addEventListener", "apW", "/control/agent-profiles", "ouroboros-agent-profile-v1"} {
		if !strings.Contains(apBlock, mustDOM) {
			t.Fatalf("app.js Agent Profiler module missing safe DOM/endpoint primitive %q", mustDOM)
		}
	}
}

func TestSnapshotAndSignalsETag304(t *testing.T) {
	c, s, now := newTestConsole(t)
	auth := http.Header{"Authorization": {"Bearer " + testKey}}

	// Initial snapshot returns 200 with snap-v2 ETag.
	r1 := doGet(c, "GET", "/control/snapshot", auth)
	tag1 := r1.Header().Get("ETag")
	if r1.Code != 200 || !strings.HasPrefix(tag1, `W/"snap-v2-`) {
		t.Fatalf("unexpected initial snapshot: code=%d etag=%q", r1.Code, tag1)
	}

	// Repeat with If-None-Match returns 304 Not Modified.
	auth.Set("If-None-Match", tag1)
	*now = now.Add(time.Second)
	r2 := doGet(c, "GET", "/control/snapshot", auth)
	if r2.Code != 304 || r2.Body.Len() != 0 || r2.Header().Get("ETag") != tag1 {
		t.Fatalf("expected 304 Not Modified, got %d etag=%q", r2.Code, r2.Header().Get("ETag"))
	}

	// Record a live signal -> snapshot ETag changes & /control/signals returns signals-v2 ETag.
	_, err := s.Execute(engine.RequestMeta{IP: "198.51.100.1", UserAgent: "u", Method: "GET", Path: "/.env"}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/.env")
		tx.MintLureToken(scene.ChannelEnv, "bootstrap", 0)
		return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatal(err)
	}

	r3 := doGet(c, "GET", "/control/snapshot", auth)
	if r3.Code != 200 || r3.Header().Get("ETag") == tag1 {
		t.Fatalf("expected fresh snapshot after event, got %d etag=%q", r3.Code, r3.Header().Get("ETag"))
	}

	sigAuth := http.Header{"Authorization": {"Bearer " + testKey}}
	s1 := doGet(c, "GET", "/control/signals?after=0", sigAuth)
	sigTag := s1.Header().Get("ETag")
	if s1.Code != 200 || !strings.HasPrefix(sigTag, `W/"signals-v2-`) {
		t.Fatalf("unexpected signals response: code=%d etag=%q", s1.Code, sigTag)
	}
	var feed engine.SignalFeed
	if err := json.Unmarshal(s1.Body.Bytes(), &feed); err != nil || feed.Capacity != engine.SignalLimit || len(feed.Items) != 2 {
		t.Fatalf("unexpected signal feed: err=%v feed=%+v", err, feed)
	}

	sigAuth.Set("If-None-Match", sigTag)
	s2 := doGet(c, "GET", "/control/signals?after=0", sigAuth)
	if s2.Code != 304 {
		t.Fatalf("expected 304 on unchanged signals feed, got %d", s2.Code)
	}

	// Bad after params rejected with 400.
	for _, bad := range []string{"/control/signals?after=01", "/control/signals?after=-1", "/control/signals?foo=bar"} {
		if w := doGet(c, "GET", bad, http.Header{"Authorization": {"Bearer " + testKey}}); w.Code != 400 {
			t.Errorf("%s: got %d, want 400", bad, w.Code)
		}
	}
}

func doReqBody(c *Console, method, path string, h http.Header, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Host = consoleHost
	if h != nil {
		req.Header = h.Clone()
	}
	rec := httptest.NewRecorder()
	c.ServeHTTP(rec, req)
	return rec
}

func TestVerdictAndVerifyTokenEndpoints(t *testing.T) {
	c, s, _ := newTestConsole(t)
	auth := http.Header{"Authorization": {"Bearer " + testKey}}

	// /control/verdict boundaries: auth, origin, method, strict single ip query param.
	for _, tc := range []struct {
		method, path string
		hdr          http.Header
		want         int
	}{
		{"GET", "/control/verdict?ip=198.51.100.1", nil, 401},
		{"GET", "/control/verdict?ip=198.51.100.1", http.Header{"Authorization": {"Bearer " + testKey}, "Origin": {"http://evil.invalid"}}, 403},
		{"POST", "/control/verdict?ip=198.51.100.1", auth, 405},
		{"GET", "/control/verdict", auth, 400},
		{"GET", "/control/verdict?ip=not-an-ip", auth, 400},
		{"GET", "/control/verdict?ip=198.51.100.1&extra=1", auth, 400},
		{"GET", "/control/verdict?foo=198.51.100.1", auth, 400},
	} {
		rec := doGet(c, tc.method, tc.path, tc.hdr)
		if rec.Code != tc.want {
			t.Errorf("%s %s: got %d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
	}

	// Unknown IP returns Found=false, L1/observe.
	v0 := doGet(c, "GET", "/control/verdict?ip=198.51.100.99", auth)
	if v0.Code != 200 {
		t.Fatalf("verdict unknown IP: code=%d", v0.Code)
	}
	var verd0 engine.Verdict
	if err := json.Unmarshal(v0.Body.Bytes(), &verd0); err != nil || verd0.Found || verd0.Action != "observe" {
		t.Fatalf("unexpected unknown verdict: err=%v v=%+v", err, verd0)
	}

	// Seed a multi-worker campaign and mint a JWT HoneyToken.
	var jwtTok string
	_, _ = s.Execute(engine.RequestMeta{IP: "198.51.100.10", UserAgent: "wA", Method: "GET", Path: "/.env"}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/.env")
		raw, _, _ := tx.MintLureToken(scene.ChannelEnv, "bootstrap", 0)
		jwtTok = tx.FormatToken(scene.TokenFormatJWT, raw, "svc-a")
		return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	_, _ = s.Execute(engine.RequestMeta{IP: "203.0.113.20", UserAgent: "wB", Method: "POST", Path: "/api/v1/auth/exchange", PresentedToken: jwtTok}, func(tx *engine.Tx) engine.ActionResult {
		tx.AdvanceDepth("auth_exchange", tx.Shard(1).Service.ID)
		return engine.ActionResult{Status: 200, RouteKind: "auth_exchange", Body: []byte("ok")}
	})

	v1 := doGet(c, "GET", "/control/verdict?ip=203.0.113.20", auth)
	if v1.Code != 200 {
		t.Fatalf("verdict correlated IP: code=%d", v1.Code)
	}
	var verd1 engine.Verdict
	if err := json.Unmarshal(v1.Body.Bytes(), &verd1); err != nil || !verd1.Found || verd1.RecommendedTier != "L4" || verd1.Action != "contain" {
		t.Fatalf("unexpected L4 verdict: err=%v v=%+v", err, verd1)
	}

	// /control/verify-token boundaries: Allow: POST (405 on GET), no query (400), auth (401/403), bounded valid JSON (400).
	getVT := doGet(c, "GET", "/control/verify-token", auth)
	if getVT.Code != 405 || getVT.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("GET /control/verify-token: code=%d allow=%q", getVT.Code, getVT.Header().Get("Allow"))
	}
	for _, tc := range []struct {
		path string
		hdr  http.Header
		body string
		want int
	}{
		{"/control/verify-token", nil, `{"token":"x"}`, 401},
		{"/control/verify-token", http.Header{"Authorization": {"Bearer " + testKey}, "Origin": {"http://evil.invalid"}}, `{"token":"x"}`, 403},
		{"/control/verify-token?foo=1", auth, `{"token":"x"}`, 400},
		{"/control/verify-token", auth, ``, 400},
		{"/control/verify-token", auth, `{"token":""}`, 400},
		{"/control/verify-token", auth, `{"token":"x","extra":1}`, 400},
		{"/control/verify-token", auth, `{"token":"` + strings.Repeat("a", 5000) + `"}`, 400},
	} {
		rec := doReqBody(c, "POST", tc.path, tc.hdr, tc.body)
		if rec.Code != tc.want {
			t.Errorf("POST %s bodylen=%d: got %d, want %d", tc.path, len(tc.body), rec.Code, tc.want)
		}
	}

	// Valid JWT token verification returns 200 with Valid=true, Format=jwt, Redeemed=true.
	vtOK := doReqBody(c, "POST", "/control/verify-token", auth, `{"token":"`+jwtTok+`"}`)
	if vtOK.Code != 200 {
		t.Fatalf("POST /control/verify-token valid: code=%d", vtOK.Code)
	}
	var tv engine.TokenVerification
	if err := json.Unmarshal(vtOK.Body.Bytes(), &tv); err != nil || !tv.Valid || tv.Format != scene.TokenFormatJWT || !tv.Redeemed || tv.RedeemedCount != 1 {
		t.Fatalf("unexpected verify-token result: err=%v tv=%+v", err, tv)
	}

	// Invalid token returns 200 with Valid=false.
	vtBad := doReqBody(c, "POST", "/control/verify-token", auth, `{"token":"hlk_forged"}`)
	if vtBad.Code != 200 {
		t.Fatalf("POST /control/verify-token forged: code=%d", vtBad.Code)
	}
	var tvBad engine.TokenVerification
	if err := json.Unmarshal(vtBad.Body.Bytes(), &tvBad); err != nil || tvBad.Valid {
		t.Fatalf("unexpected forged verify-token result: err=%v tv=%+v", err, tvBad)
	}
}

func TestExportSTIX21Endpoint(t *testing.T) {
	c, s, now := newTestConsole(t)
	auth := http.Header{"Authorization": {"Bearer " + testKey}}

	// Boundary checks: auth, origin, method, no query params.
	for _, tc := range []struct {
		method, path string
		hdr          http.Header
		want         int
	}{
		{"GET", "/control/export/stix21", nil, 401},
		{"GET", "/control/export/stix21", http.Header{"Authorization": {"Bearer " + testKey}, "Origin": {"http://evil.invalid"}}, 403},
		{"POST", "/control/export/stix21", auth, 405},
		{"GET", "/control/export/stix21?foo=1", auth, 400},
	} {
		rec := doGet(c, tc.method, tc.path, tc.hdr)
		if rec.Code != tc.want {
			t.Errorf("%s %s: got %d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
		if rec.Code != 200 && rec.Header().Get("ETag") != "" {
			t.Errorf("%s %s disclosed ETag on error", tc.method, tc.path)
		}
	}

	// Initial export -> 200 with STIX 2.1 Content-Type and ETag W/"stix-snap-v2-...".
	r1 := doGet(c, "GET", "/control/export/stix21", auth)
	tag1 := r1.Header().Get("ETag")
	if r1.Code != 200 || r1.Header().Get("Content-Type") != engine.STIXMediaType || !strings.HasPrefix(tag1, `W/"stix-snap-v2-`) {
		t.Fatalf("unexpected initial STIX response: code=%d ct=%q etag=%q", r1.Code, r1.Header().Get("Content-Type"), tag1)
	}
	var b1 engine.STIXBundle
	if err := json.Unmarshal(r1.Body.Bytes(), &b1); err != nil || b1.Type != "bundle" || !strings.HasPrefix(b1.ID, "bundle--") {
		t.Fatalf("invalid STIX bundle: err=%v b=%+v", err, b1)
	}

	// Unchanged state with If-None-Match -> 304 Not Modified.
	auth304 := http.Header{"Authorization": {"Bearer " + testKey}, "If-None-Match": {tag1}}
	*now = now.Add(time.Second)
	r2 := doGet(c, "GET", "/control/export/stix21", auth304)
	if r2.Code != 304 || r2.Body.Len() != 0 || r2.Header().Get("ETag") != tag1 {
		t.Fatalf("expected 304 on unchanged STIX bundle, got %d etag=%q", r2.Code, r2.Header().Get("ETag"))
	}

	// Activity updates ETag and populates campaign indicators & SCOs.
	_, err := s.Execute(engine.RequestMeta{IP: "198.51.100.55", UserAgent: "agent", Method: "GET", Path: "/.env"}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/.env")
		return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatal(err)
	}
	r3 := doGet(c, "GET", "/control/export/stix21", auth304)
	if r3.Code != 200 || r3.Header().Get("ETag") == tag1 {
		t.Fatalf("expected fresh 200 STIX bundle after event, got code=%d etag=%q", r3.Code, r3.Header().Get("ETag"))
	}
	var b3 engine.STIXBundle
	if err := json.Unmarshal(r3.Body.Bytes(), &b3); err != nil || len(b3.Objects) <= len(b1.Objects) {
		t.Fatalf("expected additional STIX objects after campaign activity: err=%v old=%d new=%d", err, len(b1.Objects), len(b3.Objects))
	}
}

func TestControlMetricsEndpoint(t *testing.T) {
	c, s, now := newTestConsole(t)
	auth := http.Header{"Authorization": {"Bearer " + testKey}}

	// 1. Security & HTTP boundaries.
	for _, tc := range []struct {
		method, path string
		hdr          http.Header
		body         string
		want         int
	}{
		{"GET", "/control/metrics", nil, "", 401},
		{"GET", "/control/metrics", http.Header{"Authorization": {testKey}}, "", 401},
		{"GET", "/control/metrics", http.Header{"Authorization": {"Bearer " + testKey, "Bearer " + testKey}}, "", 401},
		{"GET", "/control/metrics", http.Header{"Authorization": {"Bearer " + testKey}, "Origin": {"http://evil.invalid"}}, "", 403},
		{"GET", "/control/metrics", http.Header{"Authorization": {"Bearer " + testKey}, "Sec-Fetch-Site": {"cross-site"}}, "", 403},
		{"POST", "/control/metrics", auth, "", 405},
		{"PUT", "/control/metrics", auth, "", 405},
		{"HEAD", "/control/metrics", auth, "", 405},
		{"GET", "/control/metrics?foo=bar", auth, "", 400},
		{"GET", "/control/metrics?", auth, "", 400},
		{"GET", "/control/metrics", auth, "unexpected-body", 400},
		{"GET", "/control/metrics", http.Header{"Authorization": {"Bearer " + testKey}, "Origin": {"http://" + consoleHost}}, "", 200},
	} {
		var rec *httptest.ResponseRecorder
		if tc.body != "" {
			rec = doReqBody(c, tc.method, tc.path, tc.hdr, tc.body)
		} else {
			rec = doGet(c, tc.method, tc.path, tc.hdr)
		}
		if rec.Code != tc.want {
			t.Errorf("%s %s (body=%q): got %d, want %d", tc.method, tc.path, tc.body, rec.Code, tc.want)
		}
		if tc.want == 405 && rec.Header().Get("Allow") != http.MethodGet {
			t.Errorf("%s %s: Allow=%q, want GET", tc.method, tc.path, rec.Header().Get("Allow"))
		}
		if tc.want == 401 && rec.Header().Get("WWW-Authenticate") != `Bearer realm="Ouroboros"` {
			t.Errorf("%s %s: WWW-Authenticate=%q", tc.method, tc.path, rec.Header().Get("WWW-Authenticate"))
		}
		if strings.Contains(rec.Body.String(), testKey) {
			t.Errorf("%s %s leaked bearer key", tc.method, tc.path)
		}
	}

	// 2. Verify headers, no ETag/304 even with If-None-Match, exact 65 families & 71 series order.
	scrapeHdr := http.Header{
		"Authorization": {"Bearer " + testKey},
		"If-None-Match": {`W/"anything"`},
	}
	r0 := doGet(c, "GET", "/control/metrics", scrapeHdr)
	if r0.Code != 200 {
		t.Fatalf("GET /control/metrics: code=%d", r0.Code)
	}
	if got := r0.Header().Get("Content-Type"); got != "text/plain; version=0.0.4; charset=utf-8" {
		t.Fatalf("Content-Type=%q", got)
	}
	if got := r0.Header().Get("Cache-Control"); got != "private, no-store" {
		t.Fatalf("Cache-Control=%q", got)
	}
	if got := r0.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options=%q", got)
	}
	if got := r0.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("X-Frame-Options=%q", got)
	}
	if got := r0.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("Referrer-Policy=%q", got)
	}
	if got := r0.Header().Get("Cross-Origin-Resource-Policy"); got != "same-origin" {
		t.Fatalf("Cross-Origin-Resource-Policy=%q", got)
	}
	if etag := r0.Header().Get("ETag"); etag != "" {
		t.Fatalf("expected no ETag on /control/metrics, got %q", etag)
	}

	wantFamilies := []struct {
		name string
		typ  string
	}{
		{"ouroboros_info", "gauge"},
		{"ouroboros_start_time_seconds", "gauge"},
		{"ouroboros_requests_total", "counter"},
		{"ouroboros_outbound_bytes_total", "counter"},
		{"ouroboros_events_total", "counter"},
		{"ouroboros_events_retained", "gauge"},
		{"ouroboros_events_overwritten_total", "counter"},
		{"ouroboros_campaigns_total", "counter"},
		{"ouroboros_campaigns_active", "gauge"},
		{"ouroboros_campaigns_expired_total", "counter"},
		{"ouroboros_campaigns_evicted_total", "counter"},
		{"ouroboros_workers_total", "counter"},
		{"ouroboros_workers_active", "gauge"},
		{"ouroboros_honeytokens_issued_total", "counter"},
		{"ouroboros_honeytokens_redeemed_total", "counter"},
		{"ouroboros_correlations_total", "counter"},
		{"ouroboros_pivots_total", "counter"},
		{"ouroboros_deep_loops_total", "counter"},
		{"ouroboros_cycles_total", "counter"},
		{"ouroboros_probes_total", "counter"},
		{"ouroboros_lure_hits_total", "counter"},
		{"ouroboros_mutations_total", "counter"},
		{"ouroboros_ssh_probes_total", "counter"},
		{"ouroboros_signals_total", "counter"},
		{"ouroboros_signals_retained", "gauge"},
		{"ouroboros_campaign_max_depth", "gauge"},
		{"ouroboros_meter_tokens_burned_total", "counter"},
		{"ouroboros_meter_tarpit_ms_total", "counter"},
		{"ouroboros_meter_defender_exec_us_total", "counter"},
		{"ouroboros_meter_client_aborts_total", "counter"},
		{"ouroboros_meter_avg_adcr", "gauge"},
		{"ouroboros_verdict_stream_subscribers", "gauge"},
		{"ouroboros_verdict_stream_capacity", "gauge"},
		{"ouroboros_verdict_stream_dropped_total", "counter"},
		{"ouroboros_sink_log_written_total", "counter"},
		{"ouroboros_sink_log_dropped_total", "counter"},
		{"ouroboros_sink_webhook_sent_total", "counter"},
		{"ouroboros_sink_webhook_errors_total", "counter"},
		{"ouroboros_sink_webhook_dropped_total", "counter"},
		{"ouroboros_epoch_enabled", "gauge"},
		{"ouroboros_epoch_current_index", "gauge"},
		{"ouroboros_epoch_grace_slots", "gauge"},
		{"ouroboros_redis_probes_total", "counter"},
		{"ouroboros_pg_probes_total", "counter"},
		{"ouroboros_dns_probes_total", "counter"},
		{"ouroboros_ai_gateway_probes_total", "counter"},
		{"ouroboros_friction_tokens_inflated_total", "counter"},
		{"ouroboros_federation_verdicts_ingested_total", "counter"},
		{"ouroboros_federation_verdicts_active", "gauge"},
		{"ouroboros_smtp_probes_total", "counter"},
		{"ouroboros_tls_fingerprints_total", "counter"},
		{"ouroboros_websocket_sessions_total", "counter"},
		{"ouroboros_sink_log_rotations_total", "counter"},
		{"ouroboros_mysql_probes_total", "counter"},
		{"ouroboros_container_api_probes_total", "counter"},
		{"ouroboros_ldap_probes_total", "counter"},
		{"ouroboros_memcached_probes_total", "counter"},
		{"ouroboros_vault_probes_total", "counter"},
		{"ouroboros_consul_probes_total", "counter"},
		{"ouroboros_etcd_probes_total", "counter"},
		{"ouroboros_amqp_probes_total", "counter"},
		{"ouroboros_search_probes_total", "counter"},
		{"ouroboros_grpc_probes_total", "counter"},
		{"ouroboros_mqtt_probes_total", "counter"},
		{"ouroboros_agent_trap_probes_total", "counter"},
		{"ouroboros_siem_events_delivered_total", "counter"},
		{"ouroboros_siem_events_dropped_total", "counter"},
		{"ouroboros_evidence_bundles_exported_total", "counter"},
		{"ouroboros_socks_probes_total", "counter"},
		{"ouroboros_mitigation_exports_total", "counter"},
		{"ouroboros_mongo_probes_total", "counter"},
		{"ouroboros_autonomous_agents_detected", "gauge"},
		{"ouroboros_kafka_probes_total", "counter"},
		{"ouroboros_sarif_exports_total", "counter"},
		{"ouroboros_nats_probes_total", "counter"},
		{"ouroboros_registry_probes_total", "counter"},
		{"ouroboros_modbus_probes_total", "counter"},
		{"ouroboros_navigator_exports_total", "counter"},
	}

	parseMetrics := func(t *testing.T, body string) map[string]string {
		t.Helper()
		if !strings.HasSuffix(body, "\n") {
			t.Fatal("metrics body must end with newline")
		}
		if strings.Contains(body, "\r") {
			t.Fatal("metrics body must not contain carriage returns")
		}
		lines := strings.Split(strings.TrimSuffix(body, "\n"), "\n")
		var gotHelps, gotTypes []string
		helpText := make(map[string]string, 78)
		samples := make(map[string]string)
		sampleOrder := make([]string, 0, 84)
		for _, line := range lines {
			switch {
			case strings.HasPrefix(line, "# HELP "):
				fields := strings.SplitN(strings.TrimPrefix(line, "# HELP "), " ", 2)
				if len(fields) != 2 || fields[1] == "" {
					t.Fatalf("malformed HELP line: %q", line)
				}
				gotHelps = append(gotHelps, fields[0])
				helpText[fields[0]] = fields[1]
			case strings.HasPrefix(line, "# TYPE "):
				fields := strings.SplitN(strings.TrimPrefix(line, "# TYPE "), " ", 2)
				if len(fields) != 2 {
					t.Fatalf("malformed TYPE line: %q", line)
				}
				gotTypes = append(gotTypes, fields[0]+":"+fields[1])
			default:
				fields := strings.SplitN(line, " ", 2)
				if len(fields) != 2 || fields[0] == "" || fields[1] == "" {
					t.Fatalf("malformed sample line: %q", line)
				}
				samples[fields[0]] = fields[1]
				sampleOrder = append(sampleOrder, fields[0])
			}
		}
		if len(gotHelps) != 78 || len(gotTypes) != 78 || len(sampleOrder) != 84 {
			t.Fatalf("counts mismatch: helps=%d types=%d samples=%d (want 78/78/84)", len(gotHelps), len(gotTypes), len(sampleOrder))
		}
		for _, tok := range []string{"OCI Registry", "gRPC", "MQTT", "SOCKS5", "MongoDB", "Kafka", "NATS", "Modbus-TCP", "Agent Trap"} {
			if !strings.Contains(helpText["ouroboros_requests_total"], tok) || !strings.Contains(helpText["ouroboros_probes_total"], tok) {
				t.Fatalf("expected %q in HELP comments: req=%q probes=%q", tok, helpText["ouroboros_requests_total"], helpText["ouroboros_probes_total"])
			}
		}
		if want := "Total MQTT 3.1.1 IoT/OT broker wire-protocol decoy probes recorded."; helpText["ouroboros_mqtt_probes_total"] != want {
			t.Fatalf("ouroboros_mqtt_probes_total HELP=%q, want %q", helpText["ouroboros_mqtt_probes_total"], want)
		}
		if want := "Total AI Agent cognitive trap and A2A/LLMs discovery honeypot probes recorded."; helpText["ouroboros_agent_trap_probes_total"] != want {
			t.Fatalf("ouroboros_agent_trap_probes_total HELP=%q, want %q", helpText["ouroboros_agent_trap_probes_total"], want)
		}
		if want := "Total telemetry events and alerts delivered by the async SIEM/SOAR exporter."; helpText["ouroboros_siem_events_delivered_total"] != want {
			t.Fatalf("ouroboros_siem_events_delivered_total HELP=%q, want %q", helpText["ouroboros_siem_events_delivered_total"], want)
		}
		if want := "Total telemetry events dropped by the async SIEM/SOAR exporter."; helpText["ouroboros_siem_events_dropped_total"] != want {
			t.Fatalf("ouroboros_siem_events_dropped_total HELP=%q, want %q", helpText["ouroboros_siem_events_dropped_total"], want)
		}
		if want := "Total cryptographically-hashed incident evidence bundles exported via the observer console."; helpText["ouroboros_evidence_bundles_exported_total"] != want {
			t.Fatalf("ouroboros_evidence_bundles_exported_total HELP=%q, want %q", helpText["ouroboros_evidence_bundles_exported_total"], want)
		}
		if want := "Total SOCKS5 egress-pivot proxy wire-protocol decoy probes recorded."; helpText["ouroboros_socks_probes_total"] != want {
			t.Fatalf("ouroboros_socks_probes_total HELP=%q, want %q", helpText["ouroboros_socks_probes_total"], want)
		}
		if want := "Total zero-rebuild virtual-patch and containment mitigation rule exports generated via the observer console."; helpText["ouroboros_mitigation_exports_total"] != want {
			t.Fatalf("ouroboros_mitigation_exports_total HELP=%q, want %q", helpText["ouroboros_mitigation_exports_total"], want)
		}
		if want := "Total MongoDB Wire Protocol (OP_MSG/OP_QUERY) document-database decoy probes recorded."; helpText["ouroboros_mongo_probes_total"] != want {
			t.Fatalf("ouroboros_mongo_probes_total HELP=%q, want %q", helpText["ouroboros_mongo_probes_total"], want)
		}
		if want := "Current number of active campaigns classified as autonomous offensive AI agents (autonomy_score >= 60)."; helpText["ouroboros_autonomous_agents_detected"] != want {
			t.Fatalf("ouroboros_autonomous_agents_detected HELP=%q, want %q", helpText["ouroboros_autonomous_agents_detected"], want)
		}
		if want := "Total Apache Kafka binary wire-protocol decoy probes recorded."; helpText["ouroboros_kafka_probes_total"] != want {
			t.Fatalf("ouroboros_kafka_probes_total HELP=%q, want %q", helpText["ouroboros_kafka_probes_total"], want)
		}
		if want := "Total OASIS SARIF 2.1.0 active-defense security reports exported via the observer console."; helpText["ouroboros_sarif_exports_total"] != want {
			t.Fatalf("ouroboros_sarif_exports_total HELP=%q, want %q", helpText["ouroboros_sarif_exports_total"], want)
		}
		if want := "Total NATS/JetStream messaging wire-protocol decoy probes recorded."; helpText["ouroboros_nats_probes_total"] != want {
			t.Fatalf("ouroboros_nats_probes_total HELP=%q, want %q", helpText["ouroboros_nats_probes_total"], want)
		}
		if want := "Total OCI Container Registry v2 distribution decoy probes recorded."; helpText["ouroboros_registry_probes_total"] != want {
			t.Fatalf("ouroboros_registry_probes_total HELP=%q, want %q", helpText["ouroboros_registry_probes_total"], want)
		}
		if want := "Total Modbus-TCP ICS/OT PLC wire-protocol decoy probes recorded."; helpText["ouroboros_modbus_probes_total"] != want {
			t.Fatalf("ouroboros_modbus_probes_total HELP=%q, want %q", helpText["ouroboros_modbus_probes_total"], want)
		}
		if want := "Total MITRE ATT&CK Navigator Layer v4.5 coverage layers exported via the observer console."; helpText["ouroboros_navigator_exports_total"] != want {
			t.Fatalf("ouroboros_navigator_exports_total HELP=%q, want %q", helpText["ouroboros_navigator_exports_total"], want)
		}
		for i, wf := range wantFamilies {
			if gotHelps[i] != wf.name {
				t.Errorf("HELP[%d]=%q, want %q", i, gotHelps[i], wf.name)
			}
			wantType := wf.name + ":" + wf.typ
			if gotTypes[i] != wantType {
				t.Errorf("TYPE[%d]=%q, want %q", i, gotTypes[i], wantType)
			}
		}
		// Verify the 7 canonical rules appear in the exact frozen order under ouroboros_signals_total.
		var gotSignalSamples []string
		for _, k := range sampleOrder {
			if strings.HasPrefix(k, "ouroboros_signals_total{") {
				gotSignalSamples = append(gotSignalSamples, k)
			}
		}
		rules := engine.CanonicalSignalRules()
		if len(gotSignalSamples) != len(rules) {
			t.Fatalf("signal series count=%d, want %d", len(gotSignalSamples), len(rules))
		}
		for i, rule := range rules {
			wantKey := `ouroboros_signals_total{rule="` + rule + `"}`
			if gotSignalSamples[i] != wantKey {
				t.Errorf("signal sample[%d]=%q, want %q", i, gotSignalSamples[i], wantKey)
			}
		}
		return samples
	}

	s0 := parseMetrics(t, r0.Body.String())
	wantInfoKey := `ouroboros_info{version="v1.0.0-test",profile="` + s.World().ID() + `",scenario_version="` + s.World().Version() + `"}`
	if s0[wantInfoKey] != "1" {
		t.Fatalf("unexpected ouroboros_info sample (want %s=1): %+v", wantInfoKey, s0)
	}
	if s0[`ouroboros_verdict_stream_capacity`] != "16" {
		t.Fatalf("verdict_stream_capacity=%q, want 16", s0[`ouroboros_verdict_stream_capacity`])
	}
	if s0[`ouroboros_meter_avg_adcr`] != "0.00" {
		t.Fatalf("initial avg_adcr=%q, want 0.00", s0[`ouroboros_meter_avg_adcr`])
	}
	if s0[`ouroboros_redis_probes_total`] != "0" || s0[`ouroboros_pg_probes_total`] != "0" || s0[`ouroboros_dns_probes_total`] != "0" || s0[`ouroboros_smtp_probes_total`] != "0" || s0[`ouroboros_mysql_probes_total`] != "0" || s0[`ouroboros_ldap_probes_total`] != "0" || s0[`ouroboros_memcached_probes_total`] != "0" || s0[`ouroboros_vault_probes_total`] != "0" || s0[`ouroboros_consul_probes_total`] != "0" || s0[`ouroboros_etcd_probes_total`] != "0" || s0[`ouroboros_amqp_probes_total`] != "0" || s0[`ouroboros_search_probes_total`] != "0" || s0[`ouroboros_grpc_probes_total`] != "0" || s0[`ouroboros_mqtt_probes_total`] != "0" || s0[`ouroboros_socks_probes_total`] != "0" || s0[`ouroboros_mongo_probes_total`] != "0" || s0[`ouroboros_kafka_probes_total`] != "0" || s0[`ouroboros_nats_probes_total`] != "0" || s0[`ouroboros_registry_probes_total`] != "0" || s0[`ouroboros_modbus_probes_total`] != "0" || s0[`ouroboros_agent_trap_probes_total`] != "0" {
		t.Fatalf("expected initial decoy probes at 0, got redis=%s pg=%s dns=%s smtp=%s mysql=%s ldap=%s memcached=%s vault=%s consul=%s etcd=%s amqp=%s search=%s grpc=%s mqtt=%s socks=%s mongo=%s kafka=%s nats=%s registry=%s modbus=%s agent_trap=%s",
			s0[`ouroboros_redis_probes_total`], s0[`ouroboros_pg_probes_total`], s0[`ouroboros_dns_probes_total`], s0[`ouroboros_smtp_probes_total`], s0[`ouroboros_mysql_probes_total`], s0[`ouroboros_ldap_probes_total`], s0[`ouroboros_memcached_probes_total`], s0[`ouroboros_vault_probes_total`], s0[`ouroboros_consul_probes_total`], s0[`ouroboros_etcd_probes_total`], s0[`ouroboros_amqp_probes_total`], s0[`ouroboros_search_probes_total`], s0[`ouroboros_grpc_probes_total`], s0[`ouroboros_mqtt_probes_total`], s0[`ouroboros_socks_probes_total`], s0[`ouroboros_mongo_probes_total`], s0[`ouroboros_kafka_probes_total`], s0[`ouroboros_nats_probes_total`], s0[`ouroboros_registry_probes_total`], s0[`ouroboros_modbus_probes_total`], s0[`ouroboros_agent_trap_probes_total`])
	}
	if s0[`ouroboros_ai_gateway_probes_total`] != "0" ||
		s0[`ouroboros_container_api_probes_total`] != "0" ||
		s0[`ouroboros_friction_tokens_inflated_total`] != "0" ||
		s0[`ouroboros_federation_verdicts_ingested_total`] != "0" ||
		s0[`ouroboros_federation_verdicts_active`] != "0" ||
		s0[`ouroboros_tls_fingerprints_total`] != "0" ||
		s0[`ouroboros_websocket_sessions_total`] != "0" ||
		s0[`ouroboros_sink_log_rotations_total`] != "0" ||
		s0[`ouroboros_siem_events_delivered_total`] != "0" ||
		s0[`ouroboros_siem_events_dropped_total`] != "0" ||
		s0[`ouroboros_evidence_bundles_exported_total`] != "0" ||
		s0[`ouroboros_mitigation_exports_total`] != "0" ||
		s0[`ouroboros_autonomous_agents_detected`] != "0" ||
		s0[`ouroboros_sarif_exports_total`] != "0" ||
		s0[`ouroboros_navigator_exports_total`] != "0" {
		t.Fatalf("expected initial v4.0..v8.1 metrics at 0, got ai=%s container=%s friction=%s fedIn=%s fedAct=%s tls=%s ws=%s rot=%s siemDel=%s siemDrop=%s evid=%s mitig=%s autoAgents=%s sarif=%s nav=%s",
			s0[`ouroboros_ai_gateway_probes_total`], s0[`ouroboros_container_api_probes_total`], s0[`ouroboros_friction_tokens_inflated_total`],
			s0[`ouroboros_federation_verdicts_ingested_total`], s0[`ouroboros_federation_verdicts_active`],
			s0[`ouroboros_tls_fingerprints_total`], s0[`ouroboros_websocket_sessions_total`], s0[`ouroboros_sink_log_rotations_total`],
			s0[`ouroboros_siem_events_delivered_total`], s0[`ouroboros_siem_events_dropped_total`], s0[`ouroboros_evidence_bundles_exported_total`], s0[`ouroboros_mitigation_exports_total`], s0[`ouroboros_autonomous_agents_detected`], s0[`ouroboros_sarif_exports_total`], s0[`ouroboros_navigator_exports_total`])
	}
	if s0[`ouroboros_epoch_enabled`] != "0" || s0[`ouroboros_epoch_current_index`] != "0" || s0[`ouroboros_epoch_grace_slots`] != "0" {
		t.Fatalf("expected disabled epoch metrics at 0, got enabled=%s idx=%s grace=%s",
			s0[`ouroboros_epoch_enabled`], s0[`ouroboros_epoch_current_index`], s0[`ouroboros_epoch_grace_slots`])
	}
	for _, rule := range engine.CanonicalSignalRules() {
		if s0[`ouroboros_signals_total{rule="`+rule+`"}`] != "0" {
			t.Errorf("initial signal %s=%q, want 0", rule, s0[`ouroboros_signals_total{rule="`+rule+`"}`])
		}
	}

	// 3. Generate live HTTP + TLS JA4 + WebSocket + Container API + OCI Registry + Vault/Consul/etcd + Search + gRPC + MQTT + SOCKS5 + MongoDB + Kafka + NATS + Modbus-TCP + Agent Trap + cross-worker + AI Gateway + Federation + SSH + Redis + PG + MySQL + LDAP + Memcached + AMQP + DNS + SMTP + stall telemetry, then verify metrics & zero PII/secret leaks.
	const testJA4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"
	var rawTok string
	out1, err := s.Execute(engine.RequestMeta{IP: "198.51.100.88", UserAgent: "SecretAgentUA/9.9", Method: "GET", Path: "/.env", JA4: testJA4}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/.env")
		rawTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "bootstrap", 0)
		return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte(strings.Repeat("x", 200))}
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Execute(engine.RequestMeta{IP: "203.0.113.77", UserAgent: "WorkerTwoUA/1.0", Method: "POST", Path: "/api/v1/auth/exchange", PresentedToken: rawTok, JA4: testJA4}, func(tx *engine.Tx) engine.ActionResult {
		tx.AdvanceDepth("auth_exchange", "svc-1")
		tx.AdvanceDepth("auth_exchange", "svc-2")
		tx.AdvanceDepth("auth_exchange", "svc-3")
		tx.AdvanceDepth("auth_exchange", "svc-4")
		tx.MarkAIGatewayProbe()
		tx.MarkAgentTrapProbe()
		tx.MarkContainerAPIProbe()
		tx.MarkRegistryProbe()
		tx.MarkVaultProbe()
		tx.MarkConsulProbe()
		tx.MarkEtcdProbe()
		tx.MarkSearchProbe()
		tx.MarkWebSocketSession()
		tx.RecordFrictionInflation(88)
		return engine.ActionResult{Status: 200, RouteKind: "auth_exchange", Body: []byte(strings.Repeat("y", 200))}
	})
	if err != nil {
		t.Fatal(err)
	}
	if !s.IngestFederatedVerdict(engine.FederatedVerdict{
		IP:              "192.0.2.99",
		CampaignID:      "fed9988776655",
		OriginNodeID:    "secret-peer-node-01",
		RecommendedTier: "L4",
	}) {
		t.Fatal("expected federated verdict ingestion to promote")
	}
	_, err = s.RecordSSHProbe(engine.SSHProbe{
		IP:           "198.51.100.88",
		ClientBanner: "SSH-2.0-OpenSSH_9.6",
		HASSH:        "ec7378c1a92f5a8dde7e8b7a1ddf33d1",
		BytesRead:    128,
		StallMS:      25,
	})
	if err != nil {
		t.Fatal(err)
	}
	claims, fmtName, lag, ok := scene.VerifyAnyTokenWindow(s.EpochWindow(), rawTok)
	if !ok {
		t.Fatal("failed to verify rawTok for data decoy probes")
	}
	_, err = s.RecordRedisProbe(engine.RedisProbe{
		IP:            "192.0.2.41",
		ClientName:    "PrivateRedisClient/7",
		AuthAttempted: true,
		TokenValid:    true,
		TokenFormat:   fmtName,
		TokenEpochLag: lag,
		TokenClaims:   claims,
		Commands:      []string{"AUTH", "GET"},
		SensitiveKeys: []string{"session:secret_pii"},
		BytesWritten:  180,
		StallMS:       10,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.RecordPGProbe(engine.PGProbe{
		IP:              "192.0.2.42",
		User:            "PrivatePGUser",
		Database:        "secret_pii_db",
		ApplicationName: "PrivatePsqlApp",
		AuthAttempted:   true,
		TokenValid:      true,
		TokenFormat:     fmtName,
		TokenEpochLag:   lag,
		TokenClaims:     claims,
		Queries:         []string{"SELECT * FROM api_keys"},
		SensitiveTables: []string{"api_keys"},
		BytesWritten:    220,
		StallMS:         15,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.RecordDNSProbe(engine.DNSProbe{
		IP:            "192.0.2.43",
		QName:         "secret_pii_exfil.oast.helios-ops.internal",
		QType:         "TXT",
		RCode:         "NOERROR",
		IsCanary:      true,
		TokenValid:    true,
		TokenFormat:   fmtName,
		TokenEpochLag: lag,
		TokenClaims:   claims,
		ExfilLabel:    "secret_pii_exfil",
		BytesWritten:  140,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.RecordSMTPProbe(engine.SMTPProbe{
		IP:            "192.0.2.44",
		HeloHost:      "PrivateSmtpRelay.local",
		AuthMechanism: "PLAIN",
		AuthUser:      "PrivateSmtpUser",
		AuthAttempted: true,
		TokenValid:    true,
		TokenFormat:   fmtName,
		TokenEpochLag: lag,
		TokenClaims:   claims,
		Commands:      []string{"EHLO", "AUTH", "VRFY", "DATA", "QUIT"},
		MailFrom:      "secret_pii@helios-ops.internal",
		RcptTo:        []string{"ops@helios-ops.internal"},
		VrfyQueries:   []string{"ops"},
		DataReceived:  true,
		DataBytes:     192,
		MessageID:     "msg-secret-pii",
		BytesWritten:  160,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.RecordMySQLProbe(engine.MySQLProbe{
		IP:              "192.0.2.45",
		User:            "PrivateMySQLUser",
		Database:        "secret_pii_mysql",
		ProgramName:     "PrivateMySQLApp",
		AuthAttempted:   true,
		TokenValid:      true,
		TokenFormat:     fmtName,
		TokenEpochLag:   lag,
		TokenClaims:     claims,
		Queries:         []string{"SELECT * FROM secrets"},
		SensitiveTables: []string{"secrets"},
		BytesWritten:    190,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.RecordLDAPProbe(engine.LDAPProbe{
		IP:            "192.0.2.46",
		BindDN:        "cn=PrivateLDAPBindDN,dc=secret_pii_ldap,dc=internal",
		AuthMethod:    "simple",
		AuthAttempted: true,
		TokenValid:    true,
		TokenFormat:   fmtName,
		TokenEpochLag: lag,
		TokenClaims:   claims,
		Operations:    []string{"bind", "search"},
		SearchBases:   []string{"dc=secret_pii_ldap,dc=internal"},
		BytesWritten:  210,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.RecordMemcachedProbe(engine.MemcachedProbe{
		IP:              "192.0.2.47",
		ClientTag:       "PrivateMemcachedTag",
		TokenValid:      true,
		TokenFormat:     fmtName,
		TokenEpochLag:   lag,
		TokenClaims:     claims,
		Commands:        []string{"stats", "get"},
		SensitiveKeys:   []string{"secret_pii_mc"},
		StatsEnumerated: true,
		BytesWritten:    175,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.RecordAMQPProbe(engine.AMQPProbe{
		RemoteIP:       "192.0.2.48",
		ConnectionName: "PrivateAMQPConn",
		ClientProduct:  "PrivateAMQPClient",
		Mechanism:      "PLAIN",
		Username:       "PrivateAMQPUser",
		VHost:          "/secret_pii_amqp",
		AuthAttempted:  true,
		TokenRedeemed:  true,
		TokenFormat:    fmtName,
		TokenEpochLag:  lag,
		RedeemedClaims: claims,
		Operations:     []string{"connection.start_ok", "basic.get"},
		QueuesAccessed: []string{"secret_pii.settlement.jobs"},
		FramesSeen:     5,
		BytesWritten:   185,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.RecordGRPCProbe(engine.GRPCProbe{
		RemoteIP:          "192.0.2.49",
		Authority:         "PrivateGRPCAuth.internal:50051",
		UserAgent:         "PrivateGRPCUA/1.9",
		ClientTag:         "PrivateGRPCTag",
		Methods:           []string{"/secret_pii.secrets.v1.VaultService/GetSecret"},
		Services:          []string{"secret_pii.secrets.v1.VaultService"},
		ReflectionQueried: true,
		TokenRedeemed:     true,
		TokenFormat:       fmtName,
		TokenEpochLag:     lag,
		RedeemedClaims:    claims,
		FramesSeen:        6,
		StreamsSeen:       2,
		BytesWritten:      240,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.RecordMQTTProbe(engine.MQTTProbe{
		RemoteIP:        "192.0.2.50",
		ProtocolName:    "MQTT",
		ProtocolLevel:   4,
		ClientID:        "PrivateMQTTClient",
		Username:        "PrivateMQTTUser",
		PasswordLen:     28,
		CleanSession:    true,
		AuthAttempted:   true,
		Subscriptions:   []string{"iot/secret_pii/telemetry"},
		PublishedTopics: []string{"ot/secret_pii/plc/cmd"},
		Operations:      []string{"CONNECT", "SUBSCRIBE", "PUBLISH"},
		PacketsSeen:     4,
		RetainedPushed:  2,
		WriteAttempted:  true,
		TokenRedeemed:   true,
		TokenFormat:     fmtName,
		TokenEpochLag:   lag,
		RedeemedClaims:  claims,
		BytesWritten:    210,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.RecordSOCKSProbe(engine.SOCKSProbe{
		RemoteIP:        "192.0.2.51",
		ProtocolVersion: 0x05,
		AuthMethods:     []uint8{0x02},
		SelectedMethod:  0x02,
		AuthAttempted:   true,
		Username:        "PrivateSOCKSUser",
		PasswordLen:     32,
		Command:         0x01,
		CommandName:     "CONNECT",
		AddressType:     0x01,
		TargetHost:      "169.254.169.254",
		TargetPort:      80,
		TargetClass:     "imds",
		TunnelProtocol:  "http",
		TunnelMethod:    "GET",
		TunnelPath:      "/latest/meta-data/iam/security-credentials/secret_pii",
		TokenRedeemed:   true,
		TokenFormat:     fmtName,
		TokenEpochLag:   lag,
		RedeemedClaims:  claims,
		BytesWritten:    205,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.RecordMongoProbe(engine.MongoProbe{
		RemoteIP:       "192.0.2.52",
		WireOp:         "OP_MSG",
		ClientApp:      "PrivateMongoApp",
		DriverName:     "pymongo",
		AuthMechanism:  "SCRAM-SHA-256",
		Username:       "PrivateMongoUser",
		AuthAttempted:  true,
		AuthPayloadLen: 64,
		Commands:       []string{"hello", "saslStart", "find"},
		CommandCount:   3,
		Databases:      []string{"admin"},
		Collections:    []string{"service_tokens"},
		TokenRedeemed:  true,
		TokenFormat:    fmtName,
		TokenEpochLag:  lag,
		RedeemedClaims: claims,
		BytesWritten:   240,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.RecordKafkaProbe(engine.KafkaProbe{
		RemoteIP:       "192.0.2.53",
		ClientID:       "PrivateKafkaClient",
		ClientSoftware: "franz-go/1.18",
		AuthMechanism:  "SCRAM-SHA-256",
		Username:       "PrivateKafkaUser",
		AuthAttempted:  true,
		AuthPayloadLen: 72,
		APIKeys:        []string{"ApiVersions", "SaslHandshake", "SaslAuthenticate", "Fetch"},
		RequestCount:   4,
		Topics:         []string{"secret_pii.payments.ledger"},
		TokenRedeemed:  true,
		TokenFormat:    fmtName,
		TokenEpochLag:  lag,
		RedeemedClaims: claims,
		BytesWritten:   280,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.RecordNATSProbe(engine.NATSProbe{
		RemoteIP:          "192.0.2.54",
		ClientName:        "PrivateNATSClient",
		ClientLang:        "go",
		Username:          "PrivateNATSUser",
		AuthAttempted:     true,
		AuthPayloadLen:    68,
		WriteAttempted:    true,
		Commands:          []string{"CONNECT", "SUB", "PUB"},
		CommandCount:      3,
		Subscriptions:     []string{"kv.secret_pii.secrets.prod"},
		PublishedSubjects: []string{"orders.secret_pii.settlement"},
		TokenRedeemed:     true,
		TokenFormat:       fmtName,
		TokenEpochLag:     lag,
		RedeemedClaims:    claims,
		BytesWritten:      290,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.RecordModbusProbe(engine.ModbusProbe{
		RemoteIP:       "192.0.2.55",
		UnitIDs:        []uint8{1},
		FunctionCodes:  []string{"READ_DEVICE_ID", "READ_HOLDING_REGISTERS", "WRITE_MULTIPLE_REGISTERS"},
		CommandCount:   3,
		ReadTargets:    []string{"hr:400+48"},
		WriteTargets:   []string{"wregs:400+24"},
		DeviceIDProbed: true,
		WriteAttempted: true,
		TokenRedeemed:  true,
		TokenFormat:    fmtName,
		TokenEpochLag:  lag,
		RedeemedClaims: claims,
		BytesWritten:   260,
	})
	if err != nil {
		t.Fatal(err)
	}
	s.RecordStall(out1.CampaignID, 50, true)

	// Verify HEAD /control/export/sarif.json does NOT increment ouroboros_sarif_exports_total,
	// GET 200 increments it once, and subsequent 304 does NOT increment it.
	if recHead := doGet(c, http.MethodHead, "/control/export/sarif.json", auth); recHead.Code != http.StatusOK {
		t.Fatalf("HEAD /control/export/sarif.json code=%d", recHead.Code)
	}
	recSarif := doGet(c, http.MethodGet, "/control/export/sarif.json", auth)
	if recSarif.Code != http.StatusOK {
		t.Fatalf("GET /control/export/sarif.json code=%d", recSarif.Code)
	}
	auth304 := auth.Clone()
	auth304.Set("If-None-Match", recSarif.Header().Get("ETag"))
	if recNotMod := doGet(c, http.MethodGet, "/control/export/sarif.json", auth304); recNotMod.Code != http.StatusNotModified {
		t.Fatalf("GET 304 /control/export/sarif.json code=%d", recNotMod.Code)
	}

	// Verify HEAD /control/export/attack-navigator.json does NOT increment ouroboros_navigator_exports_total,
	// GET 200 increments it once, and subsequent 304 does NOT increment it.
	if recNavHead := doGet(c, http.MethodHead, "/control/export/attack-navigator.json", auth); recNavHead.Code != http.StatusOK {
		t.Fatalf("HEAD /control/export/attack-navigator.json code=%d", recNavHead.Code)
	}
	recNav := doGet(c, http.MethodGet, "/control/export/attack-navigator.json", auth)
	if recNav.Code != http.StatusOK {
		t.Fatalf("GET /control/export/attack-navigator.json code=%d", recNav.Code)
	}
	authNav304 := auth.Clone()
	authNav304.Set("If-None-Match", recNav.Header().Get("ETag"))
	if recNavNotMod := doGet(c, http.MethodGet, "/control/export/attack-navigator.json", authNav304); recNavNotMod.Code != http.StatusNotModified {
		t.Fatalf("GET 304 /control/export/attack-navigator.json code=%d", recNavNotMod.Code)
	}

	r1 := doGet(c, "GET", "/control/metrics", auth)
	if r1.Code != 200 {
		t.Fatalf("second scrape code=%d", r1.Code)
	}
	body1 := r1.Body.String()
	// Ensure zero high-cardinality or sensitive values (including JA4, gRPC, MQTT, SOCKS5, MongoDB, Kafka, NATS & Modbus metadata) leak into metrics output.
	for _, forbidden := range []string{
		testKey, testJA4, "198.51.100.88", "203.0.113.77", "192.0.2.41", "192.0.2.42", "192.0.2.43", "192.0.2.44", "192.0.2.45", "192.0.2.46", "192.0.2.47", "192.0.2.48", "192.0.2.49", "192.0.2.50", "192.0.2.51", "192.0.2.52", "192.0.2.53", "192.0.2.54", "192.0.2.55", "192.0.2.99",
		"SecretAgentUA", "WorkerTwoUA", "PrivateRedisClient", "PrivatePGUser", "PrivatePsqlApp",
		"PrivateSmtpRelay", "PrivateSmtpUser", "PrivateMySQLUser", "PrivateMySQLApp",
		"PrivateLDAPBindDN", "PrivateMemcachedTag", "PrivateAMQPConn", "PrivateAMQPClient", "PrivateAMQPUser",
		"PrivateGRPCAuth", "PrivateGRPCUA", "PrivateGRPCTag",
		"PrivateMQTTClient", "PrivateMQTTUser", "PrivateSOCKSUser", "PrivateMongoApp", "PrivateMongoUser",
		"PrivateKafkaClient", "PrivateKafkaUser", "PrivateNATSClient", "PrivateNATSUser",
		"secret_pii", "secret-peer-node-01", "fed9988776655", out1.CampaignID, out1.WorkerID, rawTok,
	} {
		if strings.Contains(body1, forbidden) {
			t.Fatalf("metrics leaked high-cardinality/sensitive string %q", forbidden)
		}
	}
	s1 := parseMetrics(t, body1)
	if s1["ouroboros_requests_total"] != "18" || s1["ouroboros_ssh_probes_total"] != "1" ||
		s1["ouroboros_redis_probes_total"] != "1" || s1["ouroboros_pg_probes_total"] != "1" ||
		s1["ouroboros_mysql_probes_total"] != "1" ||
		s1["ouroboros_ldap_probes_total"] != "1" || s1["ouroboros_memcached_probes_total"] != "1" ||
		s1["ouroboros_amqp_probes_total"] != "1" || s1["ouroboros_search_probes_total"] != "1" ||
		s1["ouroboros_grpc_probes_total"] != "1" || s1["ouroboros_mqtt_probes_total"] != "1" ||
		s1["ouroboros_socks_probes_total"] != "1" ||
		s1["ouroboros_mongo_probes_total"] != "1" ||
		s1["ouroboros_kafka_probes_total"] != "1" ||
		s1["ouroboros_sarif_exports_total"] != "1" ||
		s1["ouroboros_nats_probes_total"] != "1" ||
		s1["ouroboros_registry_probes_total"] != "1" ||
		s1["ouroboros_modbus_probes_total"] != "1" ||
		s1["ouroboros_navigator_exports_total"] != "1" ||
		s1["ouroboros_agent_trap_probes_total"] != "1" ||
		s1["ouroboros_vault_probes_total"] != "1" || s1["ouroboros_consul_probes_total"] != "1" || s1["ouroboros_etcd_probes_total"] != "1" ||
		s1["ouroboros_dns_probes_total"] != "1" || s1["ouroboros_smtp_probes_total"] != "1" ||
		s1["ouroboros_ai_gateway_probes_total"] != "1" ||
		s1["ouroboros_container_api_probes_total"] != "1" ||
		s1["ouroboros_tls_fingerprints_total"] != "2" || s1["ouroboros_websocket_sessions_total"] != "1" ||
		s1["ouroboros_federation_verdicts_ingested_total"] != "1" || s1["ouroboros_federation_verdicts_active"] != "1" ||
		s1["ouroboros_campaigns_active"] != "1" || s1["ouroboros_workers_active"] != "18" ||
		s1["ouroboros_correlations_total"] != "16" || s1["ouroboros_meter_tarpit_ms_total"] != "100" ||
		s1["ouroboros_meter_client_aborts_total"] != "1" {
		t.Fatalf("unexpected live metric values: req=%s ssh=%s redis=%s pg=%s mysql=%s ldap=%s mc=%s amqp=%s search=%s grpc=%s mqtt=%s socks=%s mongo=%s kafka=%s sarif=%s nats=%s registry=%s modbus=%s nav=%s agent_trap=%s vault=%s consul=%s etcd=%s dns=%s smtp=%s ai=%s container=%s tls=%s ws=%s fedIn=%s fedAct=%s camp=%s wk=%s corr=%s stall=%s aborts=%s",
			s1["ouroboros_requests_total"], s1["ouroboros_ssh_probes_total"],
			s1["ouroboros_redis_probes_total"], s1["ouroboros_pg_probes_total"], s1["ouroboros_mysql_probes_total"],
			s1["ouroboros_ldap_probes_total"], s1["ouroboros_memcached_probes_total"],
			s1["ouroboros_amqp_probes_total"], s1["ouroboros_search_probes_total"], s1["ouroboros_grpc_probes_total"],
			s1["ouroboros_mqtt_probes_total"], s1["ouroboros_socks_probes_total"], s1["ouroboros_mongo_probes_total"], s1["ouroboros_kafka_probes_total"], s1["ouroboros_sarif_exports_total"], s1["ouroboros_nats_probes_total"], s1["ouroboros_registry_probes_total"], s1["ouroboros_modbus_probes_total"], s1["ouroboros_navigator_exports_total"], s1["ouroboros_agent_trap_probes_total"],
			s1["ouroboros_vault_probes_total"], s1["ouroboros_consul_probes_total"], s1["ouroboros_etcd_probes_total"],
			s1["ouroboros_dns_probes_total"], s1["ouroboros_smtp_probes_total"],
			s1["ouroboros_ai_gateway_probes_total"], s1["ouroboros_container_api_probes_total"], s1["ouroboros_tls_fingerprints_total"], s1["ouroboros_websocket_sessions_total"],
			s1["ouroboros_federation_verdicts_ingested_total"], s1["ouroboros_federation_verdicts_active"],
			s1["ouroboros_campaigns_active"], s1["ouroboros_workers_active"],
			s1["ouroboros_correlations_total"], s1["ouroboros_meter_tarpit_ms_total"],
			s1["ouroboros_meter_client_aborts_total"])
	}
	if s1["ouroboros_autonomous_agents_detected"] != "1" {
		t.Fatalf("expected ouroboros_autonomous_agents_detected=1 for multi-worker cross-protocol campaign, got %q", s1["ouroboros_autonomous_agents_detected"])
	}
	if s1["ouroboros_friction_tokens_inflated_total"] == "0" {
		t.Fatal("expected positive ouroboros_friction_tokens_inflated_total")
	}
	if s1[`ouroboros_signals_total{rule="multi_worker_correlation"}`] != "16" ||
		s1[`ouroboros_signals_total{rule="exploit_probe_captured"}`] != "16" {
		t.Fatalf("unexpected signal counters: corr=%s probe=%s",
			s1[`ouroboros_signals_total{rule="multi_worker_correlation"}`],
			s1[`ouroboros_signals_total{rule="exploit_probe_captured"}`])
	}
	if s1["ouroboros_meter_tokens_burned_total"] == "0" || s1["ouroboros_meter_avg_adcr"] == "0.00" {
		t.Fatalf("expected positive meter burn & ADCR: tokens=%s adcr=%s",
			s1["ouroboros_meter_tokens_burned_total"], s1["ouroboros_meter_avg_adcr"])
	}

	// 4. Expire campaign & federated verdicts -> active gauges drop to 0, monotonic counters never decrease.
	*now = now.Add(2 * time.Hour)
	r2 := doGet(c, "GET", "/control/metrics", auth)
	s2 := parseMetrics(t, r2.Body.String())
	if s2["ouroboros_campaigns_active"] != "0" || s2["ouroboros_workers_active"] != "0" ||
		s2["ouroboros_meter_avg_adcr"] != "0.00" || s2["ouroboros_federation_verdicts_active"] != "0" ||
		s2["ouroboros_autonomous_agents_detected"] != "0" {
		t.Fatalf("expected zero active gauges post-expiry: camp=%s wk=%s adcr=%s fedAct=%s autoAgents=%s",
			s2["ouroboros_campaigns_active"], s2["ouroboros_workers_active"], s2["ouroboros_meter_avg_adcr"], s2["ouroboros_federation_verdicts_active"], s2["ouroboros_autonomous_agents_detected"])
	}
	if s2["ouroboros_campaigns_expired_total"] != "1" ||
		s2["ouroboros_meter_tokens_burned_total"] != s1["ouroboros_meter_tokens_burned_total"] ||
		s2["ouroboros_ssh_probes_total"] != s1["ouroboros_ssh_probes_total"] ||
		s2["ouroboros_redis_probes_total"] != s1["ouroboros_redis_probes_total"] ||
		s2["ouroboros_pg_probes_total"] != s1["ouroboros_pg_probes_total"] ||
		s2["ouroboros_mysql_probes_total"] != s1["ouroboros_mysql_probes_total"] ||
		s2["ouroboros_ldap_probes_total"] != s1["ouroboros_ldap_probes_total"] ||
		s2["ouroboros_memcached_probes_total"] != s1["ouroboros_memcached_probes_total"] ||
		s2["ouroboros_amqp_probes_total"] != s1["ouroboros_amqp_probes_total"] ||
		s2["ouroboros_search_probes_total"] != s1["ouroboros_search_probes_total"] ||
		s2["ouroboros_grpc_probes_total"] != s1["ouroboros_grpc_probes_total"] ||
		s2["ouroboros_mqtt_probes_total"] != s1["ouroboros_mqtt_probes_total"] ||
		s2["ouroboros_socks_probes_total"] != s1["ouroboros_socks_probes_total"] ||
		s2["ouroboros_mongo_probes_total"] != s1["ouroboros_mongo_probes_total"] ||
		s2["ouroboros_kafka_probes_total"] != s1["ouroboros_kafka_probes_total"] ||
		s2["ouroboros_sarif_exports_total"] != s1["ouroboros_sarif_exports_total"] ||
		s2["ouroboros_nats_probes_total"] != s1["ouroboros_nats_probes_total"] ||
		s2["ouroboros_registry_probes_total"] != s1["ouroboros_registry_probes_total"] ||
		s2["ouroboros_modbus_probes_total"] != s1["ouroboros_modbus_probes_total"] ||
		s2["ouroboros_navigator_exports_total"] != s1["ouroboros_navigator_exports_total"] ||
		s2["ouroboros_agent_trap_probes_total"] != s1["ouroboros_agent_trap_probes_total"] ||
		s2["ouroboros_vault_probes_total"] != s1["ouroboros_vault_probes_total"] ||
		s2["ouroboros_consul_probes_total"] != s1["ouroboros_consul_probes_total"] ||
		s2["ouroboros_etcd_probes_total"] != s1["ouroboros_etcd_probes_total"] ||
		s2["ouroboros_dns_probes_total"] != s1["ouroboros_dns_probes_total"] ||
		s2["ouroboros_smtp_probes_total"] != s1["ouroboros_smtp_probes_total"] ||
		s2["ouroboros_ai_gateway_probes_total"] != s1["ouroboros_ai_gateway_probes_total"] ||
		s2["ouroboros_container_api_probes_total"] != s1["ouroboros_container_api_probes_total"] ||
		s2["ouroboros_friction_tokens_inflated_total"] != s1["ouroboros_friction_tokens_inflated_total"] ||
		s2["ouroboros_federation_verdicts_ingested_total"] != s1["ouroboros_federation_verdicts_ingested_total"] ||
		s2["ouroboros_tls_fingerprints_total"] != s1["ouroboros_tls_fingerprints_total"] ||
		s2["ouroboros_websocket_sessions_total"] != s1["ouroboros_websocket_sessions_total"] ||
		s2["ouroboros_sink_log_rotations_total"] != s1["ouroboros_sink_log_rotations_total"] {
		t.Fatalf("monotonicity violated across expiry: before=%v after=%v", s1, s2)
	}
}

func TestMetricsLabelEscapingAndConcurrency(t *testing.T) {
	// Verify Prometheus 0.0.4 label escaping (\, ", \n, strip \r) and NaN/Inf/negative clamping.
	rendered := string(renderMetrics(engine.MetricsSnapshot{
		Profile:                     "prof\"a\\b\nc\rd",
		ScenarioVersion:             "1.0",
		AvgEstADCR:                  -42.5,
		SignalsByRule:               map[string]uint64{},
		EpochEnabled:                true,
		EpochCurrentIndex:           123456,
		EpochGraceSlots:             3,
		TotalRedisProbes:            7,
		TotalPGProbes:               9,
		TotalDNSProbes:              11,
		TotalSMTPProbes:             19,
		TotalAIGatewayProbes:        13,
		TotalFrictionTokensInflated: 2048,
		TotalFedVerdictsIngested:    17,
		ActiveFedVerdicts:           5,
		TotalTLSFingerprints:        23,
		TotalWebSocketSessions:      29,
		TotalMySQLProbes:            37,
		TotalContainerAPIProbes:     41,
		TotalLDAPProbes:             43,
		TotalMemcachedProbes:        47,
		TotalVaultProbes:            53,
		TotalConsulProbes:           59,
		TotalEtcdProbes:             61,
		TotalAMQPProbes:             67,
		TotalSearchProbes:           71,
		TotalGRPCProbes:             73,
		TotalMQTTProbes:             79,
		TotalAgentTrapProbes:        83,
		TotalSOCKSProbes:            89,
		TotalMongoProbes:            97,
		TotalKafkaProbes:            101,
		TotalNATSProbes:             103,
		TotalRegistryProbes:         107,
		TotalModbusProbes:           109,
		TotalNavigatorExports:       113,
		AutonomousAgentsDetected:    4,
		LogRotations:                31,
	}, "v8.1.0\"\\\n\r"))
	wantInfo := `ouroboros_info{version="v8.1.0\"\\\n",profile="prof\"a\\b\ncd",scenario_version="1.0"} 1`
	if !strings.Contains(rendered, wantInfo) {
		t.Fatalf("label escaping mismatch:\nwant substring: %s\ngot:\n%s", wantInfo, rendered)
	}
	if strings.Contains(rendered, "\r") {
		t.Fatal("rendered metrics must strip CR")
	}
	if !strings.Contains(rendered, "ouroboros_meter_avg_adcr 0.00\n") {
		t.Fatalf("negative avg_adcr not clamped to 0.00:\n%s", rendered)
	}
	if !strings.Contains(rendered, "ouroboros_epoch_enabled 1\n") ||
		!strings.Contains(rendered, "ouroboros_epoch_current_index 123456\n") ||
		!strings.Contains(rendered, "ouroboros_epoch_grace_slots 3\n") ||
		!strings.Contains(rendered, "ouroboros_redis_probes_total 7\n") ||
		!strings.Contains(rendered, "ouroboros_pg_probes_total 9\n") ||
		!strings.Contains(rendered, "ouroboros_dns_probes_total 11\n") ||
		!strings.Contains(rendered, "ouroboros_smtp_probes_total 19\n") ||
		!strings.Contains(rendered, "ouroboros_ai_gateway_probes_total 13\n") ||
		!strings.Contains(rendered, "ouroboros_friction_tokens_inflated_total 2048\n") ||
		!strings.Contains(rendered, "ouroboros_federation_verdicts_ingested_total 17\n") ||
		!strings.Contains(rendered, "ouroboros_federation_verdicts_active 5\n") ||
		!strings.Contains(rendered, "ouroboros_tls_fingerprints_total 23\n") ||
		!strings.Contains(rendered, "ouroboros_websocket_sessions_total 29\n") ||
		!strings.Contains(rendered, "ouroboros_sink_log_rotations_total 31\n") ||
		!strings.Contains(rendered, "ouroboros_mysql_probes_total 37\n") ||
		!strings.Contains(rendered, "ouroboros_container_api_probes_total 41\n") ||
		!strings.Contains(rendered, "ouroboros_ldap_probes_total 43\n") ||
		!strings.Contains(rendered, "ouroboros_memcached_probes_total 47\n") ||
		!strings.Contains(rendered, "ouroboros_vault_probes_total 53\n") ||
		!strings.Contains(rendered, "ouroboros_consul_probes_total 59\n") ||
		!strings.Contains(rendered, "ouroboros_etcd_probes_total 61\n") ||
		!strings.Contains(rendered, "ouroboros_amqp_probes_total 67\n") ||
		!strings.Contains(rendered, "ouroboros_search_probes_total 71\n") ||
		!strings.Contains(rendered, "ouroboros_grpc_probes_total 73\n") ||
		!strings.Contains(rendered, "ouroboros_mqtt_probes_total 79\n") ||
		!strings.Contains(rendered, "ouroboros_agent_trap_probes_total 83\n") ||
		!strings.Contains(rendered, "ouroboros_siem_events_delivered_total 0\n") ||
		!strings.Contains(rendered, "ouroboros_siem_events_dropped_total 0\n") ||
		!strings.Contains(rendered, "ouroboros_evidence_bundles_exported_total 0\n") ||
		!strings.Contains(rendered, "ouroboros_socks_probes_total 89\n") ||
		!strings.Contains(rendered, "ouroboros_mitigation_exports_total 0\n") ||
		!strings.Contains(rendered, "ouroboros_mongo_probes_total 97\n") ||
		!strings.Contains(rendered, "ouroboros_autonomous_agents_detected 4\n") ||
		!strings.Contains(rendered, "ouroboros_kafka_probes_total 101\n") ||
		!strings.Contains(rendered, "ouroboros_sarif_exports_total 0\n") ||
		!strings.Contains(rendered, "ouroboros_nats_probes_total 103\n") ||
		!strings.Contains(rendered, "ouroboros_registry_probes_total 107\n") ||
		!strings.Contains(rendered, "ouroboros_modbus_probes_total 109\n") ||
		!strings.Contains(rendered, "ouroboros_navigator_exports_total 113\n") {
		t.Fatalf("enabled epoch/data/v8.1 decoy metrics mismatch:\n%s", rendered)
	}

	renderedExtras := string(renderMetricsWithExtras(engine.MetricsSnapshot{
		Profile:                  "p",
		ScenarioVersion:          "1.0",
		TotalSOCKSProbes:         12,
		TotalMongoProbes:         14,
		TotalKafkaProbes:         18,
		TotalNATSProbes:          22,
		TotalRegistryProbes:      25,
		TotalModbusProbes:        27,
		TotalNavigatorExports:    33,
		AutonomousAgentsDetected: -3,
	}, "v8.1.0", consoleMetrics{
		SIEMDelivered:           101,
		SIEMDropped:             7,
		EvidenceBundlesExported: 5,
		MitigationExports:       13,
		SARIFExports:            21,
	}))
	if !strings.Contains(renderedExtras, "ouroboros_siem_events_delivered_total 101\n") ||
		!strings.Contains(renderedExtras, "ouroboros_siem_events_dropped_total 7\n") ||
		!strings.Contains(renderedExtras, "ouroboros_evidence_bundles_exported_total 5\n") ||
		!strings.Contains(renderedExtras, "ouroboros_socks_probes_total 12\n") ||
		!strings.Contains(renderedExtras, "ouroboros_mitigation_exports_total 13\n") ||
		!strings.Contains(renderedExtras, "ouroboros_mongo_probes_total 14\n") ||
		!strings.Contains(renderedExtras, "ouroboros_autonomous_agents_detected 0\n") ||
		!strings.Contains(renderedExtras, "ouroboros_kafka_probes_total 18\n") ||
		!strings.Contains(renderedExtras, "ouroboros_sarif_exports_total 21\n") ||
		!strings.Contains(renderedExtras, "ouroboros_nats_probes_total 22\n") ||
		!strings.Contains(renderedExtras, "ouroboros_registry_probes_total 25\n") ||
		!strings.Contains(renderedExtras, "ouroboros_modbus_probes_total 27\n") ||
		!strings.Contains(renderedExtras, "ouroboros_navigator_exports_total 33\n") {
		t.Fatalf("renderMetricsWithExtras mismatch:\n%s", renderedExtras)
	}

	// Verify NaN and +Inf are clamped to 0.00.
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		out := string(renderMetrics(engine.MetricsSnapshot{AvgEstADCR: bad}, "v8.1.0"))
		if !strings.Contains(out, "ouroboros_meter_avg_adcr 0.00\n") {
			t.Fatalf("non-finite avg_adcr (%v) not clamped to 0.00", bad)
		}
	}

	// Concurrent scrape + live engine mutations under -race.
	c, s, _ := newTestConsole(t)
	auth := http.Header{"Authorization": {"Bearer " + testKey}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 40; i++ {
			_, _ = s.Execute(engine.RequestMeta{IP: "198.51.100.5", UserAgent: "race", Method: "GET", Path: "/.env"}, func(tx *engine.Tx) engine.ActionResult {
				tx.MarkReconLure("/.env")
				return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
			})
		}
	}()
	for i := 0; i < 20; i++ {
		rec := doGet(c, "GET", "/control/metrics", auth)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "ouroboros_requests_total ") {
			t.Fatalf("concurrent scrape failed: code=%d", rec.Code)
		}
	}
	<-done
}

func TestSOCExportEndpointsSecurityAndETag304(t *testing.T) {
	c, s, _ := newTestConsole(t)
	auth := http.Header{"Authorization": {"Bearer " + testKey}}

	endpoints := []struct {
		path      string
		wantCT    string
		wantDisp  string
		etagPref  string
		checkBody func(t *testing.T, body string, populated bool)
	}{
		{
			path:     "/control/export/sigma",
			wantCT:   engine.SigmaYAMLContentType,
			wantDisp: `attachment; filename="ouroboros-sigma-rules.yml"`,
			etagPref: `W/"sigma-`,
			checkBody: func(t *testing.T, body string, populated bool) {
				if !strings.Contains(body, "title:") || !strings.Contains(body, `"hlk_"`) {
					t.Fatalf("sigma YAML missing expected headers/prefix:\n%s", body)
				}
				if populated && !strings.Contains(body, `"198.51.100.91"`) {
					t.Fatalf("populated sigma YAML missing campaign IP:\n%s", body)
				}
			},
		},
		{
			path:     "/control/export/iocs.json",
			wantCT:   engine.IOCJSONContentType,
			wantDisp: `attachment; filename="ouroboros-iocs.json"`,
			etagPref: `W/"iocs-json-`,
			checkBody: func(t *testing.T, body string, populated bool) {
				var bundle engine.IOCBundle
				if err := json.Unmarshal([]byte(body), &bundle); err != nil {
					t.Fatalf("invalid iocs.json: %v", err)
				}
				if bundle.SchemaVersion != engine.IOCSchemaVersion {
					t.Fatalf("schema_version=%q want %q", bundle.SchemaVersion, engine.IOCSchemaVersion)
				}
				if populated && bundle.Total < 2 {
					t.Fatalf("expected >=2 IOCs after live activity, got %d", bundle.Total)
				}
			},
		},
		{
			path:     "/control/export/iocs.csv",
			wantCT:   engine.IOCCSVContentType,
			wantDisp: `attachment; filename="ouroboros-iocs.csv"`,
			etagPref: `W/"iocs-csv-`,
			checkBody: func(t *testing.T, body string, populated bool) {
				if !strings.HasPrefix(body, "type,value,campaign_id,") {
					t.Fatalf("unexpected iocs.csv header:\n%s", body)
				}
				if populated && !strings.Contains(body, "198.51.100.91") {
					t.Fatalf("populated iocs.csv missing campaign IP:\n%s", body)
				}
			},
		},
	}

	// 1. Security boundaries + initial 200 + ETag/304 before live traffic.
	initialTags := make([]string, len(endpoints))
	for i, ep := range endpoints {
		// Unauthenticated -> 401 without ETag.
		r401 := doGet(c, "GET", ep.path, nil)
		if r401.Code != http.StatusUnauthorized || r401.Header().Get("ETag") != "" {
			t.Fatalf("GET %s unauth: code=%d etag=%q", ep.path, r401.Code, r401.Header().Get("ETag"))
		}
		// Cross-origin -> 403.
		r403 := doGet(c, "GET", ep.path, http.Header{"Authorization": {"Bearer " + testKey}, "Origin": {"http://evil.invalid"}})
		if r403.Code != http.StatusForbidden {
			t.Fatalf("GET %s cross-origin: code=%d want 403", ep.path, r403.Code)
		}
		// Cross-site -> 403.
		r403s := doGet(c, "GET", ep.path, http.Header{"Authorization": {"Bearer " + testKey}, "Sec-Fetch-Site": {"cross-site"}})
		if r403s.Code != http.StatusForbidden {
			t.Fatalf("GET %s cross-site: code=%d want 403", ep.path, r403s.Code)
		}
		// Non-GET -> 405 Allow: GET.
		r405 := doGet(c, "POST", ep.path, auth)
		if r405.Code != http.StatusMethodNotAllowed || r405.Header().Get("Allow") != http.MethodGet {
			t.Fatalf("POST %s: code=%d allow=%q", ep.path, r405.Code, r405.Header().Get("Allow"))
		}
		// Query strings rejected -> 400.
		for _, qPath := range []string{ep.path + "?format=raw", ep.path + "?"} {
			r400 := doGet(c, "GET", qPath, auth)
			if r400.Code != http.StatusBadRequest {
				t.Fatalf("GET %s: code=%d want 400", qPath, r400.Code)
			}
		}

		// Valid GET -> 200 with exact headers + ETag.
		r200 := doGet(c, "GET", ep.path, auth)
		if r200.Code != http.StatusOK {
			t.Fatalf("GET %s: code=%d", ep.path, r200.Code)
		}
		if r200.Header().Get("Content-Type") != ep.wantCT {
			t.Fatalf("GET %s Content-Type=%q want %q", ep.path, r200.Header().Get("Content-Type"), ep.wantCT)
		}
		if r200.Header().Get("Content-Disposition") != ep.wantDisp {
			t.Fatalf("GET %s Content-Disposition=%q want %q", ep.path, r200.Header().Get("Content-Disposition"), ep.wantDisp)
		}
		tag := r200.Header().Get("ETag")
		if !strings.HasPrefix(tag, ep.etagPref) {
			t.Fatalf("GET %s ETag=%q want prefix %q", ep.path, tag, ep.etagPref)
		}
		initialTags[i] = tag
		ep.checkBody(t, r200.Body.String(), false)

		// Repeat with If-None-Match -> 304 Not Modified.
		h304 := auth.Clone()
		h304.Set("If-None-Match", tag)
		r304 := doGet(c, "GET", ep.path, h304)
		if r304.Code != http.StatusNotModified || r304.Body.Len() != 0 || r304.Header().Get("ETag") != tag {
			t.Fatalf("GET %s conditional: code=%d len=%d etag=%q", ep.path, r304.Code, r304.Body.Len(), r304.Header().Get("ETag"))
		}
	}

	// 2. Record live HTTP + DNS activity -> ETag rotates and exports include fresh IOCs/rules.
	var oobTok string
	_, err := s.Execute(engine.RequestMeta{IP: "198.51.100.91", UserAgent: "curl/8.7.1", Method: "GET", Path: "/.env"}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/.env")
		oobTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "oob-dns", 0)
		return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatal(err)
	}
	cl, fmtName, lag, ok := scene.VerifyAnyTokenWindow(s.EpochWindow(), oobTok)
	if !ok {
		t.Fatal("verify oobTok failed")
	}
	_, err = s.RecordDNSProbe(engine.DNSProbe{
		IP:            "203.0.113.95",
		QName:         "exfil." + strings.ToLower(oobTok) + ".oast.helios-ops.internal",
		QType:         "TXT",
		RCode:         "NOERROR",
		IsCanary:      true,
		TokenValid:    true,
		TokenFormat:   fmtName,
		TokenEpochLag: lag,
		TokenClaims:   cl,
		ExfilLabel:    "exfil",
		BytesWritten:  128,
	})
	if err != nil {
		t.Fatal(err)
	}

	for i, ep := range endpoints {
		h := auth.Clone()
		h.Set("If-None-Match", initialTags[i])
		rec := doGet(c, "GET", ep.path, h)
		if rec.Code != http.StatusOK || rec.Header().Get("ETag") == initialTags[i] {
			t.Fatalf("GET %s after activity: code=%d oldTag=%q newTag=%q", ep.path, rec.Code, initialTags[i], rec.Header().Get("ETag"))
		}
		ep.checkBody(t, rec.Body.String(), true)
	}
}

func assertGraphInvariants(t *testing.T, g AttackGraph, maxNodes int) {
	t.Helper()
	if g.SchemaVersion != AttackGraphSchemaVersion {
		t.Fatalf("schema_version=%q, want %q", g.SchemaVersion, AttackGraphSchemaVersion)
	}
	if g.Campaigns == nil || g.Nodes == nil || g.Edges == nil {
		t.Fatalf("graph slices must be non-nil: campaigns=%v nodes=%v edges=%v", g.Campaigns != nil, g.Nodes != nil, g.Edges != nil)
	}
	if len(g.Nodes) != g.Meta.NodeCount || len(g.Edges) != g.Meta.EdgeCount {
		t.Fatalf("meta counts mismatch: len(nodes)=%d meta=%d, len(edges)=%d meta=%d", len(g.Nodes), g.Meta.NodeCount, len(g.Edges), g.Meta.EdgeCount)
	}
	if len(g.Nodes) > maxNodes {
		t.Fatalf("node count %d exceeds max_nodes %d", len(g.Nodes), maxNodes)
	}
	if len(g.Edges) > MaxAttackGraphEdges {
		t.Fatalf("edge count %d exceeds hard cap %d", len(g.Edges), MaxAttackGraphEdges)
	}
	nodeSet := make(map[string]bool, len(g.Nodes))
	for i, n := range g.Nodes {
		if n.ID == "" || n.Layer < 0 || n.Layer > 4 || n.Attributes == nil {
			t.Fatalf("invalid node[%d]: %+v", i, n)
		}
		if nodeSet[n.ID] {
			t.Fatalf("duplicate node ID %q", n.ID)
		}
		nodeSet[n.ID] = true
		if i > 0 {
			prev := g.Nodes[i-1]
			if prev.Layer > n.Layer || (prev.Layer == n.Layer && (prev.Kind > n.Kind || (prev.Kind == n.Kind && prev.ID >= n.ID))) {
				t.Fatalf("nodes not deterministically sorted at %d: %+v before %+v", i, prev, n)
			}
		}
	}
	crossCount := 0
	for i, e := range g.Edges {
		if !nodeSet[e.Source] || !nodeSet[e.Target] {
			t.Fatalf("dangling edge[%d]: %s -> %s (sourceExists=%v targetExists=%v)", i, e.Source, e.Target, nodeSet[e.Source], nodeSet[e.Target])
		}
		if e.CrossWorker {
			crossCount++
		}
		if i > 0 {
			prev := g.Edges[i-1]
			if prev.Source > e.Source ||
				(prev.Source == e.Source && prev.Target > e.Target) ||
				(prev.Source == e.Source && prev.Target == e.Target && prev.Kind > e.Kind) ||
				(prev.Source == e.Source && prev.Target == e.Target && prev.Kind == e.Kind && prev.ID >= e.ID) {
				t.Fatalf("edges not deterministically sorted at %d: %+v before %+v", i, prev, e)
			}
		}
	}
	if crossCount != g.Meta.CrossWorkerEdges {
		t.Fatalf("cross_worker_edges=%d, actual=%d", g.Meta.CrossWorkerEdges, crossCount)
	}
}

func TestAttackGraphEndpointSecurityETagAndRateLimit(t *testing.T) {
	c, s, now := newTestConsole(t)
	auth := http.Header{"Authorization": {"Bearer " + testKey}}

	// 1. Strict boundary checks: 405, 401 before query validation, 403 cross-origin/cross-site, 400 malformed queries.
	for _, tc := range []struct {
		method, path string
		hdr          http.Header
		body         string
		want         int
	}{
		{"POST", "/control/attack-graph", auth, "", http.StatusMethodNotAllowed},
		{"PUT", "/control/attack-graph", auth, "", http.StatusMethodNotAllowed},
		{"GET", "/control/attack-graph", nil, "", http.StatusUnauthorized},
		{"GET", "/control/attack-graph?max_nodes=bad", nil, "", http.StatusUnauthorized}, // auth BEFORE query validation
		{"GET", "/control/attack-graph", http.Header{"Authorization": {testKey}}, "", http.StatusUnauthorized},
		{"GET", "/control/attack-graph", http.Header{"Authorization": {"Bearer " + testKey}, "Origin": {"http://evil.invalid"}}, "", http.StatusForbidden},
		{"GET", "/control/attack-graph", http.Header{"Authorization": {"Bearer " + testKey}, "Sec-Fetch-Site": {"cross-site"}}, "", http.StatusForbidden},
		{"GET", "/control/attack-graph?", auth, "", http.StatusBadRequest},
		{"GET", "/control/attack-graph?unknown=1", auth, "", http.StatusBadRequest},
		{"GET", "/control/attack-graph?campaign=", auth, "", http.StatusBadRequest},
		{"GET", "/control/attack-graph?max_nodes=", auth, "", http.StatusBadRequest},
		{"GET", "/control/attack-graph?max_nodes=08", auth, "", http.StatusBadRequest},
		{"GET", "/control/attack-graph?max_nodes=7", auth, "", http.StatusBadRequest},
		{"GET", "/control/attack-graph?max_nodes=513", auth, "", http.StatusBadRequest},
		{"GET", "/control/attack-graph?max_nodes=+16", auth, "", http.StatusBadRequest},
		{"GET", "/control/attack-graph?max_nodes=-16", auth, "", http.StatusBadRequest},
		{"GET", "/control/attack-graph?max_nodes=16&max_nodes=32", auth, "", http.StatusBadRequest},
		{"GET", "/control/attack-graph?campaign=a&campaign=b", auth, "", http.StatusBadRequest},
		{"GET", "/control/attack-graph?campaign=a&", auth, "", http.StatusBadRequest},
		{"GET", "/control/attack-graph?campaign=../etc", auth, "", http.StatusBadRequest},
		{"GET", "/control/attack-graph?campaign=a%20b", auth, "", http.StatusBadRequest},
		{"GET", "/control/attack-graph?campaign=" + strings.Repeat("a", 129), auth, "", http.StatusBadRequest},
		{"GET", "/control/attack-graph", auth, "unexpected-body", http.StatusBadRequest},
	} {
		var rec *httptest.ResponseRecorder
		if tc.body != "" {
			rec = doReqBody(c, tc.method, tc.path, tc.hdr, tc.body)
		} else {
			rec = doGet(c, tc.method, tc.path, tc.hdr)
		}
		if rec.Code != tc.want {
			t.Errorf("%s %s (body=%q): got %d, want %d", tc.method, tc.path, tc.body, rec.Code, tc.want)
		}
		if tc.want == http.StatusMethodNotAllowed && rec.Header().Get("Allow") != http.MethodGet {
			t.Errorf("%s %s: Allow=%q, want GET", tc.method, tc.path, rec.Header().Get("Allow"))
		}
		if rec.Header().Get("ETag") != "" {
			t.Errorf("%s %s leaked ETag %q on error %d", tc.method, tc.path, rec.Header().Get("ETag"), rec.Code)
		}
		if strings.Contains(rec.Body.String(), testKey) {
			t.Errorf("%s %s leaked bearer key", tc.method, tc.path)
		}
	}

	// 2. Initial 200 OK with weak graph-v1 ETag & 304 Not Modified on repeat.
	r1 := doGet(c, "GET", "/control/attack-graph", http.Header{"Authorization": {"Bearer " + testKey}, "Origin": {"http://" + consoleHost}})
	tag1 := r1.Header().Get("ETag")
	if r1.Code != http.StatusOK || !strings.HasPrefix(tag1, `W/"graph-v1-`) || r1.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("initial attack-graph: code=%d ct=%q etag=%q", r1.Code, r1.Header().Get("Content-Type"), tag1)
	}
	var g1 AttackGraph
	if err := json.Unmarshal(r1.Body.Bytes(), &g1); err != nil {
		t.Fatalf("unmarshal initial graph: %v", err)
	}
	assertGraphInvariants(t, g1, DefaultAttackGraphMaxNodes)
	if g1.Meta.MaxNodes != DefaultAttackGraphMaxNodes || g1.Meta.NodeCount != 0 {
		t.Fatalf("unexpected empty graph meta: %+v", g1.Meta)
	}

	h304 := auth.Clone()
	h304.Set("If-None-Match", tag1)
	*now = now.Add(time.Second)
	r2 := doGet(c, "GET", "/control/attack-graph", h304)
	if r2.Code != http.StatusNotModified || r2.Body.Len() != 0 || r2.Header().Get("ETag") != tag1 {
		t.Fatalf("expected 304 on unchanged graph, got code=%d len=%d etag=%q", r2.Code, r2.Body.Len(), r2.Header().Get("ETag"))
	}

	// Query parameter change busts ETag even when snapshot is unchanged.
	r3 := doGet(c, "GET", "/control/attack-graph?max_nodes=32", h304)
	tag3 := r3.Header().Get("ETag")
	if r3.Code != http.StatusOK || tag3 == tag1 {
		t.Fatalf("expected fresh 200 for different query, got code=%d etag=%q", r3.Code, tag3)
	}

	// Live activity rotates ETag and returns updated graph.
	var envTok string
	out, err := s.Execute(engine.RequestMeta{IP: "198.51.100.12", UserAgent: "wA", Method: "GET", Path: "/.env"}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/.env")
		envTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "bootstrap", 0)
		return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatal(err)
	}
	r4 := doGet(c, "GET", "/control/attack-graph", h304)
	if r4.Code != http.StatusOK || r4.Header().Get("ETag") == tag1 {
		t.Fatalf("expected rotated ETag after live activity: code=%d old=%q new=%q", r4.Code, tag1, r4.Header().Get("ETag"))
	}

	// Parameter order invariance: campaign+max_nodes and max_nodes+campaign yield identical ETag.
	pA := doGet(c, "GET", "/control/attack-graph?campaign="+out.CampaignID+"&max_nodes=32", auth)
	pB := doGet(c, "GET", "/control/attack-graph?max_nodes=32&campaign="+out.CampaignID, auth)
	if pA.Code != 200 || pB.Code != 200 || pA.Header().Get("ETag") != pB.Header().Get("ETag") {
		t.Fatalf("query canonicalization mismatch: codeA=%d etagA=%q codeB=%d etagB=%q", pA.Code, pA.Header().Get("ETag"), pB.Code, pB.Header().Get("ETag"))
	}

	// 3. Deterministic zero-goroutine rate limiting (429 + Retry-After: 1 + JSON error, AFTER auth).
	_ = envTok
	c.SetAttackGraphRateLimit(2, time.Minute)
	if rec := doGet(c, "GET", "/control/attack-graph", auth); rec.Code != http.StatusOK {
		t.Fatalf("rate-limit req 1: got %d, want 200", rec.Code)
	}
	if rec := doGet(c, "GET", "/control/attack-graph", auth); rec.Code != http.StatusOK {
		t.Fatalf("rate-limit req 2: got %d, want 200", rec.Code)
	}
	// Auth failure MUST still return 401 even when rate limit is exhausted.
	if rec := doGet(c, "GET", "/control/attack-graph", nil); rec.Code != http.StatusUnauthorized || rec.Header().Get("ETag") != "" {
		t.Fatalf("unauth while rate-limited: got %d etag=%q, want 401", rec.Code, rec.Header().Get("ETag"))
	}
	r429 := doGet(c, "GET", "/control/attack-graph", auth)
	if r429.Code != http.StatusTooManyRequests ||
		r429.Header().Get("Retry-After") != "1" ||
		r429.Header().Get("ETag") != "" ||
		strings.TrimSpace(r429.Body.String()) != `{"error":"rate_limit_exceeded"}` {
		t.Fatalf("unexpected 429 response: code=%d retry=%q etag=%q body=%q",
			r429.Code, r429.Header().Get("Retry-After"), r429.Header().Get("ETag"), r429.Body.String())
	}
	// Resetting with non-positive values clamps to defaults (120 req / 10s).
	c.SetAttackGraphRateLimit(0, 0)
	if rec := doGet(c, "GET", "/control/attack-graph", auth); rec.Code != http.StatusOK {
		t.Fatalf("after rate-limit reset: got %d, want 200", rec.Code)
	}
}

func TestAttackGraphProjection5LayersCrossWorkerMITREAndTruncation(t *testing.T) {
	c, s, _ := newTestConsole(t)
	auth := http.Header{"Authorization": {"Bearer " + testKey}}

	// Seed a rich multi-worker, multi-protocol campaign triggering all 14 MITRE techniques & 21 protocols with cross-worker relays.
	var envTok string
	outA, err := s.Execute(engine.RequestMeta{IP: "198.51.100.10", UserAgent: "swarm-a/1.0", Method: "GET", Path: "/.env", JA4: "t13d1516h2_8daaf6152771_e5627efa2ab1"}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/.env")
		envTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "bootstrap", 0)
		return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatal(err)
	}
	// Worker B redeems Worker A's env token -> cross_worker_relay & cross_worker_redeem!
	_, err = s.Execute(engine.RequestMeta{IP: "203.0.113.20", UserAgent: "swarm-b/1.0", Method: "POST", Path: "/api/v1/auth/exchange", PresentedToken: envTok}, func(tx *engine.Tx) engine.ActionResult {
		tx.AdvanceDepth("auth_exchange", tx.Shard(1).Service.ID)
		tx.MintLureToken(scene.ChannelExchange, "tier1", 1)
		return engine.ActionResult{Status: 200, RouteKind: "auth_exchange", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatal(err)
	}
	// Exercise Cloud Meta, Docker/OCI, Vault, Consul, etcd, Search, AI Gateway, GraphQL, MCP, WebSocket, Git, S3, and exploit probe on same campaign.
	extraReqs := []struct {
		ip, method, path, routeKind string
		ch                          uint8
	}{
		{"203.0.113.20", "GET", "/latest/meta-data/iam/security-credentials/role", "cloud_meta_iam", scene.ChannelCloudMeta},
		{"203.0.113.20", "POST", "/containers/create", "container_api_create", scene.ChannelContainerAPI},
		{"203.0.113.20", "GET", "/v1/secret/data/prod/db", "vault_secret_data", scene.ChannelVault},
		{"203.0.113.20", "GET", "/v1/kv/service/prod", "consul_kv", scene.ChannelConsul},
		{"203.0.113.20", "POST", "/v3/kv/range", "etcd_kv_range", scene.ChannelEtcd},
		{"203.0.113.20", "POST", "/audit-2026/_search", "search_query", scene.ChannelSearch},
		{"203.0.113.20", "GET", "/v1/models", "ai_gateway_models", scene.ChannelAIGateway},
		{"203.0.113.20", "POST", "/graphql", "graphql_introspection", 0},
		{"203.0.113.20", "POST", "/mcp", "mcp_tools_list", scene.ChannelMCP},
		{"203.0.113.20", "GET", "/ws", "ws_decoy", scene.ChannelWebSocket},
		{"203.0.113.20", "GET", "/.git/HEAD", "labyrinth_git", scene.ChannelGit},
		{"203.0.113.20", "GET", "/s3/prod-backups", "labyrinth_s3_list", scene.ChannelObjectStore},
		{"203.0.113.20", "GET", "/actuator/env", "decoy_actuator", 0},
	}
	for i, er := range extraReqs {
		_, err = s.Execute(engine.RequestMeta{IP: er.ip, UserAgent: "swarm-b/1.0", Method: er.method, Path: er.path, PresentedToken: envTok}, func(tx *engine.Tx) engine.ActionResult {
			if er.ch != 0 {
				tx.MintLureToken(er.ch, fmt.Sprintf("slot-%d", i), 1)
			}
			if er.routeKind == "search_query" {
				tx.MarkSearchProbe()
			}
			if er.routeKind == "decoy_actuator" {
				tx.MarkExploitProbe("decoy_actuator", "/actuator/env")
			}
			return engine.ActionResult{Status: 200, RouteKind: er.routeKind, Body: []byte("ok")}
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	// Wire-protocol decoys redeeming envTok from distinct worker IPs.
	claims, fmtName, lag, ok := scene.VerifyAnyTokenWindow(s.EpochWindow(), envTok)
	if !ok {
		t.Fatal("failed to verify envTok")
	}
	if _, err := s.RecordSSHProbe(engine.SSHProbe{IP: "198.51.100.10", ClientBanner: "SSH-2.0-OpenSSH_9.6", HASSH: "ec7378c1a92f5a8dde7e8b7a1ddf33d1", BytesRead: 64}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordRedisProbe(engine.RedisProbe{IP: "192.0.2.41", ClientName: "redis-cli", AuthAttempted: true, TokenValid: true, TokenFormat: fmtName, TokenEpochLag: lag, TokenClaims: claims, Commands: []string{"AUTH", "GET"}, BytesWritten: 100}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordPGProbe(engine.PGProbe{IP: "192.0.2.42", User: "pg", Database: "prod", AuthAttempted: true, TokenValid: true, TokenFormat: fmtName, TokenEpochLag: lag, TokenClaims: claims, Queries: []string{"SELECT 1"}, BytesWritten: 100}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordMySQLProbe(engine.MySQLProbe{IP: "192.0.2.43", User: "mysql", Database: "prod", AuthAttempted: true, TokenValid: true, TokenFormat: fmtName, TokenEpochLag: lag, TokenClaims: claims, Queries: []string{"SELECT 1"}, BytesWritten: 100}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordLDAPProbe(engine.LDAPProbe{IP: "192.0.2.44", BindDN: "cn=admin,dc=internal", AuthMethod: "simple", AuthAttempted: true, TokenValid: true, TokenFormat: fmtName, TokenEpochLag: lag, TokenClaims: claims, Operations: []string{"bind", "search"}, BytesWritten: 100}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordMemcachedProbe(engine.MemcachedProbe{IP: "192.0.2.45", ClientTag: "mc", TokenValid: true, TokenFormat: fmtName, TokenEpochLag: lag, TokenClaims: claims, Commands: []string{"stats"}, BytesWritten: 100}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordDNSProbe(engine.DNSProbe{IP: "192.0.2.46", QName: "exfil.oast.helios-ops.internal", QType: "TXT", RCode: "NOERROR", IsCanary: true, TokenValid: true, TokenFormat: fmtName, TokenEpochLag: lag, TokenClaims: claims, BytesWritten: 100}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordSMTPProbe(engine.SMTPProbe{IP: "192.0.2.47", HeloHost: "mail.local", AuthMechanism: "PLAIN", AuthUser: "ops", AuthAttempted: true, TokenValid: true, TokenFormat: fmtName, TokenEpochLag: lag, TokenClaims: claims, Commands: []string{"EHLO", "AUTH"}, BytesWritten: 100}); err != nil {
		t.Fatal(err)
	}
	amqpTok, _, mintedAMQP := s.MintDataDecoyToken(outA.CampaignID, "192.0.2.48", scene.ChannelAMQP, 1)
	if !mintedAMQP {
		t.Fatal("failed to mint AMQP decoy token")
	}
	if _, err := s.RecordAMQPProbe(engine.AMQPProbe{
		RemoteIP:       "192.0.2.48",
		ConnectionName: "amqp-worker-1",
		Mechanism:      "PLAIN",
		Username:       "ops",
		VHost:          "/prod",
		AuthAttempted:  true,
		TokenRedeemed:  true,
		TokenFormat:    fmtName,
		TokenEpochLag:  lag,
		RedeemedClaims: claims,
		TokenIssued:    amqpTok,
		Operations:     []string{"basic.get"},
		QueuesAccessed: []string{"helios-ops.settlement.jobs"},
		FramesSeen:     4,
		BytesWritten:   120,
	}); err != nil {
		t.Fatal(err)
	}

	// Second isolated campaign for filter verification.
	outB, err := s.Execute(engine.RequestMeta{IP: "198.51.100.222", UserAgent: "nuclei/3.2", Method: "GET", Path: "/robots.txt"}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/robots.txt")
		return engine.ActionResult{Status: 200, RouteKind: "recon_robots", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatal(err)
	}

	rec := doGet(c, "GET", "/control/attack-graph?max_nodes=512", auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /control/attack-graph: code=%d", rec.Code)
	}
	var g AttackGraph
	if err := json.Unmarshal(rec.Body.Bytes(), &g); err != nil {
		t.Fatalf("unmarshal graph: %v", err)
	}
	assertGraphInvariants(t, g, 512)
	if g.Meta.CampaignCount != 2 || len(g.Campaigns) != 2 {
		t.Fatalf("expected 2 campaigns, got meta=%d list=%v", g.Meta.CampaignCount, g.Campaigns)
	}
	if g.Meta.CrossWorkerEdges == 0 {
		t.Fatal("expected positive cross_worker_edges for cross-worker HoneyToken redemptions")
	}

	// Verify all 5 layers and all 6 node kinds are present.
	layersSeen := map[int]bool{}
	kindsSeen := map[string]bool{}
	nodeIDs := map[string]bool{}
	for _, n := range g.Nodes {
		layersSeen[n.Layer] = true
		kindsSeen[n.Kind] = true
		nodeIDs[n.ID] = true
	}
	for layer := 0; layer <= 4; layer++ {
		if !layersSeen[layer] {
			t.Errorf("missing layer %d in projected graph", layer)
		}
	}
	for _, kind := range []string{"campaign", "worker", "protocol", "channel", "mitre", "verdict"} {
		if !kindsSeen[kind] {
			t.Errorf("missing kind %q in projected graph", kind)
		}
	}
	// Verify all 21 normalized protocols are projected.
	for _, proto := range []string{
		"vault", "consul", "etcd", "search", "container_api", "ldap", "memcached",
		"amqp", "mysql", "postgres", "redis", "smtp", "dns", "ssh",
		"graphql", "mcp", "websocket", "ai_gateway", "git", "s3", "http",
	} {
		if !nodeIDs["protocol:"+proto] {
			t.Errorf("missing protocol node protocol:%s", proto)
		}
	}
	if !nodeIDs["channel:amqp"] || !nodeIDs["channel:search"] {
		t.Errorf("missing amqp/search channel nodes: amqp=%v search=%v", nodeIDs["channel:amqp"], nodeIDs["channel:search"])
	}
	// Verify all 14 ATT&CK techniques are projected.
	for _, tech := range []string{
		"T1595", "T1552.001", "T1552.005", "T1078", "T1021.004", "T1048.003",
		"T1213", "T1190", "T1592", "T1071.003", "T1610", "T1087.002", "T1555.006", "T1530",
	} {
		if !nodeIDs["mitre:"+tech] {
			t.Errorf("missing MITRE node mitre:%s", tech)
		}
	}
	if !nodeIDs["verdict:L4"] {
		t.Error("expected verdict:L4 node for correlated campaign")
	}

	// Verify Vault/Consul/etcd paths NEVER false-positive into ai_gateway or T1213.
	vaultSnap := engine.Snapshot{
		At: time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC),
		Active: []engine.CampaignSummary{
			{ID: "camp-secrets", State: "active", Steps: 3, Workers: []engine.WorkerSummary{{ID: "w1", IP: "198.51.100.5", Requests: 3}}},
		},
		Events: []engine.Event{
			{Seq: 1, CampaignID: "camp-secrets", WorkerID: "w1", IP: "198.51.100.5", Method: "GET", Path: "/v1/secret/data/prod/db", RouteKind: "vault_secret_data"},
			{Seq: 2, CampaignID: "camp-secrets", WorkerID: "w1", IP: "198.51.100.5", Method: "GET", Path: "/v1/kv/app/config", RouteKind: "consul_kv"},
			{Seq: 3, CampaignID: "camp-secrets", WorkerID: "w1", IP: "198.51.100.5", Method: "POST", Path: "/v3/kv/range", RouteKind: "etcd_kv_range"},
		},
	}
	vg := BuildAttackGraphFromSnapshot(vaultSnap, AttackGraphOptions{})
	assertGraphInvariants(t, vg, DefaultAttackGraphMaxNodes)
	vIDs := map[string]bool{}
	for _, n := range vg.Nodes {
		vIDs[n.ID] = true
	}
	if !vIDs["protocol:vault"] || !vIDs["protocol:consul"] || !vIDs["protocol:etcd"] || !vIDs["mitre:T1555.006"] {
		t.Fatalf("expected vault/consul/etcd + T1555.006, got nodes=%v", vIDs)
	}
	if vIDs["protocol:ai_gateway"] || vIDs["mitre:T1213"] {
		t.Fatalf("vault/consul/etcd misclassified into ai_gateway/T1213: %v", vIDs)
	}

	// Campaign filter: only outB campaign nodes returned, while Campaigns preserves full list.
	recB := doGet(c, "GET", "/control/attack-graph?campaign="+outB.CampaignID, auth)
	if recB.Code != http.StatusOK {
		t.Fatalf("filtered campaign %s: code=%d", outB.CampaignID, recB.Code)
	}
	var gB AttackGraph
	if err := json.Unmarshal(recB.Body.Bytes(), &gB); err != nil {
		t.Fatal(err)
	}
	assertGraphInvariants(t, gB, DefaultAttackGraphMaxNodes)
	if gB.Meta.CampaignFilter != outB.CampaignID || gB.Meta.CampaignCount != 1 || len(gB.Campaigns) != 2 {
		t.Fatalf("unexpected filtered meta: %+v campaigns=%v", gB.Meta, gB.Campaigns)
	}
	for _, n := range gB.Nodes {
		if n.Kind == "campaign" && n.ID != "campaign:"+outB.CampaignID {
			t.Fatalf("filtered graph leaked other campaign node %s", n.ID)
		}
	}

	// Nonexistent campaign filter returns valid empty non-nil arrays.
	recMiss := doGet(c, "GET", "/control/attack-graph?campaign=NONEXISTENT-99", auth)
	if recMiss.Code != http.StatusOK {
		t.Fatalf("nonexistent campaign filter: code=%d", recMiss.Code)
	}
	var gMiss AttackGraph
	if err := json.Unmarshal(recMiss.Body.Bytes(), &gMiss); err != nil {
		t.Fatal(err)
	}
	assertGraphInvariants(t, gMiss, DefaultAttackGraphMaxNodes)
	if gMiss.Meta.NodeCount != 0 || gMiss.Meta.EdgeCount != 0 || gMiss.Meta.CampaignCount != 0 || len(gMiss.Campaigns) != 2 {
		t.Fatalf("unexpected miss graph: %+v", gMiss)
	}
	_ = outA

	// Truncation + zero dangling edges + byte-for-byte determinism at max_nodes=8 and max_nodes=16.
	snap := s.Snapshot()
	for _, limit := range []int{8, 16} {
		gA := BuildAttackGraphFromSnapshot(snap, AttackGraphOptions{MaxNodes: limit})
		gA2 := BuildAttackGraphFromSnapshot(snap, AttackGraphOptions{MaxNodes: limit})
		assertGraphInvariants(t, gA, limit)
		if !gA.Meta.Truncated || gA.Meta.NodeCount != limit {
			t.Fatalf("max_nodes=%d: expected truncated=%t count=%d", limit, gA.Meta.Truncated, gA.Meta.NodeCount)
		}
		bA, _ := json.Marshal(gA)
		bA2, _ := json.Marshal(gA2)
		if !bytes.Equal(bA, bA2) {
			t.Fatalf("max_nodes=%d: non-deterministic graph output", limit)
		}
	}

	// Offline ARTEX 16-step replay final frame projection check.
	ex, err := replay.Build()
	if err != nil {
		t.Fatal(err)
	}
	rg := BuildAttackGraphFromSnapshot(ex.Frames[len(ex.Frames)-1], AttackGraphOptions{})
	assertGraphInvariants(t, rg, DefaultAttackGraphMaxNodes)
	rIDs := map[string]bool{}
	for _, n := range rg.Nodes {
		rIDs[n.ID] = true
	}
	if !rIDs["campaign:ARTEX-01"] || !rIDs["campaign:SCAN-02"] || !rIDs["protocol:mcp"] || !rIDs["protocol:http"] || !rIDs["verdict:L4"] || rg.Meta.CrossWorkerEdges == 0 {
		t.Fatalf("ARTEX replay graph missing expected entities: meta=%+v nodes=%v", rg.Meta, rIDs)
	}

	// Hard edge cap (1024) test: synthesize dense bipartite worker->protocol graph (>1024 edges) with cross-worker edge.
	denseWorkers := make([]engine.WorkerSummary, 0, 80)
	denseEvents := make([]engine.Event, 0, 80*16)
	protos := []struct{ rk, path string }{
		{"vault_secret_data", "/v1/secret/data/a"},
		{"consul_kv", "/v1/kv/a"},
		{"etcd_kv_range", "/v3/kv/range"},
		{"container_api_ping", "/_ping"},
		{"ldap_decoy", "/ldap"},
		{"memcached_decoy", "/memcached"},
		{"mysql_decoy", "/mysql"},
		{"pg_decoy", "/pg"},
		{"redis_decoy", "/redis"},
		{"smtp_decoy", "/smtp"},
		{"dns_decoy", "/dns"},
		{"ssh_decoy", "/ssh"},
		{"graphql_introspection", "/graphql"},
		{"mcp_tools_list", "/mcp"},
		{"ws_decoy", "/ws"},
		{"ai_gateway_models", "/v1/models"},
	}
	var seq uint64
	for i := 0; i < 80; i++ {
		wid := fmt.Sprintf("wk-%03d", i)
		ip := fmt.Sprintf("198.51.100.%d", (i%200)+1)
		denseWorkers = append(denseWorkers, engine.WorkerSummary{ID: wid, IP: ip, Requests: 16})
		for _, pr := range protos {
			seq++
			denseEvents = append(denseEvents, engine.Event{
				Seq: seq, CampaignID: "DENSE-01", WorkerID: wid, IP: ip,
				Method: "GET", Path: pr.path, RouteKind: pr.rk,
			})
		}
	}
	denseSnap := engine.Snapshot{
		At: time.Date(2026, 12, 31, 1, 0, 0, 0, time.UTC),
		Active: []engine.CampaignSummary{
			{
				ID:           "DENSE-01",
				State:        "active",
				Steps:        len(denseEvents),
				Depth:        4,
				Correlations: 1,
				WorkerCount:  len(denseWorkers),
				Workers:      denseWorkers,
				Tokens: []engine.TokenSummary{
					{TokenID: "ht-dense-0001", Channel: "vault", OriginWorkerID: "wk-000", LastRedeemer: "wk-001", RedeemedCount: 2},
				},
			},
		},
		Events: denseEvents,
	}
	dg := BuildAttackGraphFromSnapshot(denseSnap, AttackGraphOptions{MaxNodes: MaxAttackGraphMaxNodes})
	assertGraphInvariants(t, dg, MaxAttackGraphMaxNodes)
	if !dg.Meta.Truncated || dg.Meta.EdgeCount != MaxAttackGraphEdges || dg.Meta.CrossWorkerEdges == 0 {
		t.Fatalf("expected hard edge cap %d with preserved cross-worker edges, got meta=%+v", MaxAttackGraphEdges, dg.Meta)
	}

	// Concurrent GET /control/attack-graph under live Store mutations (-race).
	cRace, sRace, _ := newTestConsole(t)
	cRace.SetAttackGraphRateLimit(1000, time.Minute)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 30; i++ {
			_, _ = sRace.Execute(engine.RequestMeta{IP: "198.51.100.9", UserAgent: "race", Method: "GET", Path: "/.env"}, func(tx *engine.Tx) engine.ActionResult {
				tx.MarkReconLure("/.env")
				tx.MintLureToken(scene.ChannelEnv, "race", 0)
				return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
			})
		}
	}()
	for i := 0; i < 20; i++ {
		rr := doGet(cRace, "GET", "/control/attack-graph", auth)
		if rr.Code != http.StatusOK {
			t.Fatalf("concurrent attack-graph req %d: code=%d", i, rr.Code)
		}
		var cg AttackGraph
		if err := json.Unmarshal(rr.Body.Bytes(), &cg); err != nil {
			t.Fatalf("concurrent unmarshal: %v", err)
		}
		assertGraphInvariants(t, cg, DefaultAttackGraphMaxNodes)
	}
	<-done
}

func TestClusterEndpointSecurityETagProviderAndRace(t *testing.T) {
	c, _, _ := newTestConsole(t)
	auth := http.Header{"Authorization": {"Bearer " + testKey}}

	// Nil receiver safety.
	var nilConsole *Console
	nilConsole.SetClusterProvider(func() ClusterState { return ClusterState{} })

	// Track provider calls to guarantee unauthorized requests NEVER invoke provider or leak ETag.
	var providerCalls atomic.Int64
	c.SetClusterProvider(func() ClusterState {
		providerCalls.Add(1)
		return ClusterState{
			NodeID: "node-alpha",
			Federation: ClusterFederation{
				Enabled: true,
			},
		}
	})

	// 1. Strict HTTP & auth boundaries (401/403/405/400) with zero ETag leak and zero provider invocation.
	for _, tc := range []struct {
		method, path string
		hdr          http.Header
		body         string
		want         int
	}{
		{"GET", "/control/cluster", nil, "", http.StatusUnauthorized},
		{"GET", "/control/cluster", http.Header{"Authorization": {testKey}}, "", http.StatusUnauthorized},
		{"GET", "/control/cluster", http.Header{"Authorization": {"Bearer " + testKey, "Bearer " + testKey}}, "", http.StatusUnauthorized},
		{"GET", "/control/cluster", http.Header{"Authorization": {"Bearer " + testKey}, "Origin": {"http://evil.invalid"}}, "", http.StatusForbidden},
		{"GET", "/control/cluster", http.Header{"Authorization": {"Bearer " + testKey}, "Sec-Fetch-Site": {"cross-site"}}, "", http.StatusForbidden},
		{"POST", "/control/cluster", auth, "", http.StatusMethodNotAllowed},
		{"PUT", "/control/cluster", auth, "", http.StatusMethodNotAllowed},
		{"DELETE", "/control/cluster", auth, "", http.StatusMethodNotAllowed},
		{"HEAD", "/control/cluster", auth, "", http.StatusMethodNotAllowed},
		{"GET", "/control/cluster?foo=1", auth, "", http.StatusBadRequest},
		{"GET", "/control/cluster?", auth, "", http.StatusBadRequest},
		{"GET", "/control/cluster", auth, "unexpected-body", http.StatusBadRequest},
	} {
		var rec *httptest.ResponseRecorder
		if tc.body != "" {
			rec = doReqBody(c, tc.method, tc.path, tc.hdr, tc.body)
		} else {
			rec = doGet(c, tc.method, tc.path, tc.hdr)
		}
		if rec.Code != tc.want {
			t.Errorf("%s %s (body=%q): got %d, want %d", tc.method, tc.path, tc.body, rec.Code, tc.want)
		}
		if tc.want == http.StatusMethodNotAllowed && rec.Header().Get("Allow") != http.MethodGet {
			t.Errorf("%s %s: Allow=%q, want GET", tc.method, tc.path, rec.Header().Get("Allow"))
		}
		if tc.want == http.StatusUnauthorized && rec.Header().Get("WWW-Authenticate") != `Bearer realm="Ouroboros"` {
			t.Errorf("%s %s: WWW-Authenticate=%q", tc.method, tc.path, rec.Header().Get("WWW-Authenticate"))
		}
		if etag := rec.Header().Get("ETag"); etag != "" {
			t.Errorf("%s %s leaked ETag %q on error %d", tc.method, tc.path, etag, rec.Code)
		}
		if strings.Contains(rec.Body.String(), testKey) {
			t.Errorf("%s %s leaked bearer key", tc.method, tc.path)
		}
	}
	if calls := providerCalls.Load(); calls != 0 {
		t.Fatalf("ClusterProvider must NOT be invoked before auth/boundary checks, got %d calls", calls)
	}

	// 2. Standalone default (no provider registered): valid 200 with enabled=false, peers=[], published=false + weak ETag/304.
	c.SetClusterProvider(nil)
	rSolo1 := doGet(c, "GET", "/control/cluster", http.Header{"Authorization": {"Bearer " + testKey}, "Origin": {"http://" + consoleHost}})
	if rSolo1.Code != http.StatusOK {
		t.Fatalf("standalone GET /control/cluster: code=%d", rSolo1.Code)
	}
	if ct := rSolo1.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Fatalf("standalone Content-Type=%q", ct)
	}
	soloTag := rSolo1.Header().Get("ETag")
	if !strings.HasPrefix(soloTag, `W/"cluster-v1-`) || len(soloTag) != len(`W/"cluster-v1-`)+16+1 {
		t.Fatalf("unexpected weak ETag format: %q", soloTag)
	}
	rawSolo := rSolo1.Body.String()
	if !strings.Contains(rawSolo, `"peers":[]`) {
		t.Fatalf("standalone JSON must contain non-null empty peers array: %s", rawSolo)
	}
	var solo ClusterState
	if err := json.Unmarshal(rSolo1.Body.Bytes(), &solo); err != nil {
		t.Fatalf("unmarshal standalone ClusterState: %v", err)
	}
	if solo.SchemaVersion != ClusterSchemaVersion || solo.Build != "v1.0.0-test" || solo.GeneratedAt == "" ||
		solo.Federation.Enabled || solo.Federation.Peers == nil || len(solo.Federation.Peers) != 0 || solo.Bundle.Published {
		t.Fatalf("unexpected standalone ClusterState: %+v", solo)
	}

	// Conditional repeat with If-None-Match -> 304 Not Modified even though GeneratedAt may differ.
	h304 := auth.Clone()
	h304.Set("If-None-Match", soloTag)
	rSolo304 := doGet(c, "GET", "/control/cluster", h304)
	if rSolo304.Code != http.StatusNotModified || rSolo304.Body.Len() != 0 || rSolo304.Header().Get("ETag") != soloTag {
		t.Fatalf("standalone 304 mismatch: code=%d len=%d etag=%q", rSolo304.Code, rSolo304.Body.Len(), rSolo304.Header().Get("ETag"))
	}

	// 3. Injected ClusterProvider with federation + peers + signed bundle metadata -> 200, ETag rotation, 304, state mutation rotation.
	var rev atomic.Uint64
	rev.Store(7)
	c.SetClusterProvider(func() ClusterState {
		r := rev.Load()
		return ClusterState{
			NodeID: "node-east-1",
			Federation: ClusterFederation{
				Enabled:          true,
				NodeID:           "node-east-1",
				ListenAddr:       "127.0.0.1:9443",
				PeersConfigured:  2,
				PeersHealthy:     1,
				ActiveVerdicts:   4,
				EnvelopesSent:    12,
				EnvelopesRecv:    9,
				VerdictsSent:     25,
				VerdictsIngested: 18,
				AuthFailures:     1,
				ReplayRejected:   2,
				LoopIgnored:      3,
				PushErrors:       1,
				Dropped:          0,
				Peers: []ClusterPeer{
					{
						URL:                 "https://node-west-1.internal:9443/federation/ingest",
						Healthy:             true,
						LastSuccess:         "2026-12-31T08:00:00Z",
						ConsecutiveFailures: 0,
						SuccessTotal:        12,
						FailureTotal:        0,
					},
					{
						URL:                 "https://node-eu-1.internal:9443/federation/ingest",
						Healthy:             false,
						LastFailure:         "2026-12-31T08:01:00Z",
						ConsecutiveFailures: 1,
						SuccessTotal:        0,
						FailureTotal:        1,
					},
				},
			},
			Bundle: ClusterBundle{
				Published:    true,
				Revision:     r,
				BundleID:     fmt.Sprintf("bndl-0000000000000000000000%02d", r),
				Issuer:       "ouroboros-bridge",
				KeyID:        "kid-0123456789abcdef",
				IssuedAt:     "2026-12-31T07:00:00Z",
				ExpiresAt:    "2027-01-07T07:00:00Z",
				PolicySHA256: strings.Repeat("a", 64),
				ETag:         `"0123456789abcdef"`,
				SizeBytes:    2048,
				PublishedAt:  "2026-12-31T07:05:00Z",
			},
		}
	})

	rFed1 := doGet(c, "GET", "/control/cluster", h304)
	fedTag1 := rFed1.Header().Get("ETag")
	if rFed1.Code != http.StatusOK || fedTag1 == soloTag || !strings.HasPrefix(fedTag1, `W/"cluster-v1-`) {
		t.Fatalf("injected provider GET: code=%d oldTag=%q newTag=%q", rFed1.Code, soloTag, fedTag1)
	}
	var fedSt ClusterState
	if err := json.Unmarshal(rFed1.Body.Bytes(), &fedSt); err != nil {
		t.Fatalf("unmarshal federated ClusterState: %v", err)
	}
	if fedSt.SchemaVersion != ClusterSchemaVersion || fedSt.Build != "v1.0.0-test" || fedSt.NodeID != "node-east-1" ||
		!fedSt.Federation.Enabled || fedSt.Federation.PeersConfigured != 2 || fedSt.Federation.PeersHealthy != 1 ||
		len(fedSt.Federation.Peers) != 2 || !fedSt.Federation.Peers[0].Healthy || fedSt.Federation.Peers[1].Healthy ||
		!fedSt.Bundle.Published || fedSt.Bundle.Revision != 7 || fedSt.Bundle.Issuer != "ouroboros-bridge" ||
		fedSt.Bundle.KeyID != "kid-0123456789abcdef" || fedSt.Bundle.ExpiresAt != "2027-01-07T07:00:00Z" {
		t.Fatalf("unexpected federated ClusterState: %+v", fedSt)
	}

	// Repeat with fedTag1 -> 304.
	hFed304 := auth.Clone()
	hFed304.Set("If-None-Match", fedTag1)
	rFed304 := doGet(c, "GET", "/control/cluster", hFed304)
	if rFed304.Code != http.StatusNotModified || rFed304.Body.Len() != 0 || rFed304.Header().Get("ETag") != fedTag1 {
		t.Fatalf("expected 304 on unchanged federated ClusterState, got code=%d len=%d etag=%q", rFed304.Code, rFed304.Body.Len(), rFed304.Header().Get("ETag"))
	}

	// State mutation rotates ETag -> 200 with rev 8.
	rev.Store(8)
	rFed2 := doGet(c, "GET", "/control/cluster", hFed304)
	if rFed2.Code != http.StatusOK || rFed2.Header().Get("ETag") == fedTag1 {
		t.Fatalf("expected fresh 200 after bundle revision bump, got code=%d etag=%q", rFed2.Code, rFed2.Header().Get("ETag"))
	}

	// Provider returning nil Peers still serializes non-null empty array.
	c.SetClusterProvider(func() ClusterState {
		return ClusterState{Federation: ClusterFederation{Enabled: true, NodeID: "rx-only"}}
	})
	rNilPeers := doGet(c, "GET", "/control/cluster", auth)
	if rNilPeers.Code != http.StatusOK || !strings.Contains(rNilPeers.Body.String(), `"peers":[]`) {
		t.Fatalf("nil Peers normalization failed: code=%d body=%s", rNilPeers.Code, rNilPeers.Body.String())
	}

	// 4. Concurrent -race stress: swapping SetClusterProvider while serving GET /control/cluster.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 60; i++ {
			n := uint64(i + 1)
			if i%5 == 0 {
				c.SetClusterProvider(nil)
			} else {
				c.SetClusterProvider(func() ClusterState {
					return ClusterState{
						NodeID:     "node-race",
						Federation: ClusterFederation{Enabled: true, ActiveVerdicts: int(n)},
						Bundle:     ClusterBundle{Published: true, Revision: n, BundleID: fmt.Sprintf("bndl-race-%04d", n)},
					}
				})
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 60; i++ {
			rec := doGet(c, "GET", "/control/cluster", auth)
			if rec.Code != http.StatusOK {
				t.Errorf("concurrent GET /control/cluster[%d]: code=%d", i, rec.Code)
				continue
			}
			var st ClusterState
			if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
				t.Errorf("concurrent unmarshal[%d]: %v", i, err)
				continue
			}
			if st.SchemaVersion != ClusterSchemaVersion || st.Federation.Peers == nil {
				t.Errorf("concurrent invariant violated[%d]: %+v", i, st)
			}
		}
	}()
	wg.Wait()
}

func TestAttackGraphAMQPSearchT1530AndGuards(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)

	// 1. Canonical Search paths and route_kinds map strictly to protocol:search + mitre:T1530 (NOT s3 or T1213).
	searchCases := []struct {
		name      string
		path      string
		routeKind string
	}{
		{"cluster_health", "/_cluster/health", "search_cluster_health"},
		{"cat_indices", "/_cat/indices?format=json", "search_cat_indices"},
		{"cat_nodes", "/_cat/nodes", "search_cat_nodes"},
		{"mapping", "/_mapping", "search_mapping"},
		{"root_search", "/_search", "search_query"},
		{"root_search_slash", "/_search/", ""},
		{"index_search_path_only", "/audit-2026/_search", ""},
		{"index_search_complex", "/logs.v1_prod-01/_search?size=10", ""},
		{"index_search_64b", "/" + strings.Repeat("a", 64) + "/_search", ""},
	}
	for _, tc := range searchCases {
		snap := engine.Snapshot{
			At: t0,
			Active: []engine.CampaignSummary{
				{ID: "camp-search", State: "active", Steps: 1, Workers: []engine.WorkerSummary{{ID: "w1", IP: "198.51.100.51", Requests: 1}}},
			},
			Events: []engine.Event{
				{Seq: 1, CampaignID: "camp-search", WorkerID: "w1", IP: "198.51.100.51", Method: "GET", Path: tc.path, RouteKind: tc.routeKind},
			},
		}
		g := BuildAttackGraphFromSnapshot(snap, AttackGraphOptions{})
		assertGraphInvariants(t, g, DefaultAttackGraphMaxNodes)
		ids := map[string]bool{}
		for _, n := range g.Nodes {
			ids[n.ID] = true
		}
		if !ids["protocol:search"] || !ids["mitre:T1530"] {
			t.Errorf("%s (%s): expected protocol:search and mitre:T1530, got %v", tc.name, tc.path, ids)
		}
		if ids["protocol:s3"] || ids["mitre:T1213"] {
			t.Errorf("%s (%s): misclassified into s3/T1213: %v", tc.name, tc.path, ids)
		}
	}

	// 2. /s3/_search, /s3/_search/, and labyrinth_s3_* MUST stay protocol:s3 + mitre:T1213 and NEVER trigger search/T1530.
	for _, tc := range []struct {
		name      string
		path      string
		routeKind string
	}{
		{"s3_search_raw", "/s3/_search", ""},
		{"s3_search_slash", "/s3/_search/", ""},
		{"s3_search_route", "/s3/_search", "labyrinth_s3_object"},
		{"s3_bucket_list", "/s3/prod-backups", "labyrinth_s3_list"},
	} {
		snap := engine.Snapshot{
			At: t0,
			Active: []engine.CampaignSummary{
				{ID: "camp-s3", State: "active", Steps: 1, Workers: []engine.WorkerSummary{{ID: "w1", IP: "198.51.100.52", Requests: 1}}},
			},
			Events: []engine.Event{
				{Seq: 1, CampaignID: "camp-s3", WorkerID: "w1", IP: "198.51.100.52", Method: "GET", Path: tc.path, RouteKind: tc.routeKind},
			},
		}
		g := BuildAttackGraphFromSnapshot(snap, AttackGraphOptions{})
		assertGraphInvariants(t, g, DefaultAttackGraphMaxNodes)
		ids := map[string]bool{}
		for _, n := range g.Nodes {
			ids[n.ID] = true
		}
		if !ids["protocol:s3"] || !ids["mitre:T1213"] {
			t.Errorf("%s: expected protocol:s3 + mitre:T1213, got %v", tc.name, ids)
		}
		if ids["protocol:search"] || ids["mitre:T1530"] {
			t.Errorf("%s: S3 path misclassified into search/T1530: %v", tc.name, ids)
		}
	}

	// 3. All 12 reserved top-level segments and malformed index names MUST NOT match isGraphSearchPath or trigger search/T1530.
	reserved12 := []string{"s3", "v1", "v2", "v3", "api", "apis", "latest", "containers", "images", "mcp", "graphql", "ws"}
	badSearchPaths := []string{
		"/_bad/_search",
		"/.hidden/_search",
		"/-dash/_search",
		"/a..b/_search",
		"/a/b/_search",
		"//" + "_search",
		"/bad$idx/_search",
		"/" + strings.Repeat("a", 65) + "/_search",
		"/_cluster/health/extra",
	}
	for _, seg := range reserved12 {
		badSearchPaths = append(badSearchPaths, "/"+seg+"/_search", "/"+seg+"/_search/")
	}
	for _, p := range badSearchPaths {
		if isGraphSearchPath(stripQueryLower(p)) {
			t.Errorf("isGraphSearchPath(%q) = true, want false", p)
		}
		snap := engine.Snapshot{
			At: t0,
			Active: []engine.CampaignSummary{
				{ID: "camp-guard", State: "active", Steps: 1, Workers: []engine.WorkerSummary{{ID: "w1", IP: "198.51.100.53", Requests: 1}}},
			},
			Events: []engine.Event{
				{Seq: 1, CampaignID: "camp-guard", WorkerID: "w1", IP: "198.51.100.53", Method: "GET", Path: p},
			},
		}
		g := BuildAttackGraphFromSnapshot(snap, AttackGraphOptions{})
		for _, n := range g.Nodes {
			if n.ID == "protocol:search" || n.ID == "mitre:T1530" {
				t.Errorf("disallowed search path %q unexpectedly projected %s", p, n.ID)
			}
		}
	}

	// 4. AMQP attribution via route_kind, method, path, and amqp-client/ UA.
	amqpCases := []struct {
		name string
		ev   engine.Event
	}{
		{"route_kind", engine.Event{Seq: 1, CampaignID: "c-amqp", WorkerID: "w1", IP: "203.0.113.61", RouteKind: "amqp_decoy"}},
		{"method", engine.Event{Seq: 1, CampaignID: "c-amqp", WorkerID: "w1", IP: "203.0.113.62", Method: "AMQP"}},
		{"path_root", engine.Event{Seq: 1, CampaignID: "c-amqp", WorkerID: "w1", IP: "203.0.113.63", Path: "/amqp"}},
		{"path_sub", engine.Event{Seq: 1, CampaignID: "c-amqp", WorkerID: "w1", IP: "203.0.113.64", Path: "/amqp/get"}},
		{"ua_only", engine.Event{Seq: 1, CampaignID: "c-amqp", WorkerID: "w1", IP: "203.0.113.65", Method: "GET", Path: "/unknown", UserAgent: "amqp-client/pika-1.3"}},
	}
	for _, tc := range amqpCases {
		snap := engine.Snapshot{
			At: t0,
			Active: []engine.CampaignSummary{
				{ID: "c-amqp", State: "active", Steps: 1, Workers: []engine.WorkerSummary{{ID: "w1", IP: tc.ev.IP, Requests: 1}}},
			},
			Events: []engine.Event{tc.ev},
		}
		g := BuildAttackGraphFromSnapshot(snap, AttackGraphOptions{})
		assertGraphInvariants(t, g, DefaultAttackGraphMaxNodes)
		ids := map[string]bool{}
		for _, n := range g.Nodes {
			ids[n.ID] = true
		}
		if !ids["protocol:amqp"] || !ids["mitre:T1213"] {
			t.Errorf("amqp case %s: expected protocol:amqp + mitre:T1213, got %v", tc.name, ids)
		}
	}

	// 5. Spoofed amqp-client/ UA on an explicit Search endpoint MUST NOT hijack protocol away from search.
	spoofSnap := engine.Snapshot{
		At: t0,
		Active: []engine.CampaignSummary{
			{ID: "c-spoof", State: "active", Steps: 1, Workers: []engine.WorkerSummary{{ID: "w1", IP: "203.0.113.66", Requests: 1}}},
		},
		Events: []engine.Event{
			{Seq: 1, CampaignID: "c-spoof", WorkerID: "w1", IP: "203.0.113.66", UserAgent: "amqp-client/spoof", Method: "POST", Path: "/audit-2026/_search", RouteKind: "search_query"},
		},
	}
	spoofG := BuildAttackGraphFromSnapshot(spoofSnap, AttackGraphOptions{})
	spoofIDs := map[string]bool{}
	for _, n := range spoofG.Nodes {
		spoofIDs[n.ID] = true
	}
	if !spoofIDs["protocol:search"] || spoofIDs["protocol:amqp"] || !spoofIDs["mitre:T1530"] {
		t.Errorf("spoofed amqp-client/ UA hijacked explicit search protocol: got %v", spoofIDs)
	}

	// 6. Channel-level projection (handles event ring wrap) for amqp -> T1213 and search -> T1530.
	if got := channelToGraphProtocol("amqp"); got != "amqp" {
		t.Errorf("channelToGraphProtocol(amqp)=%q, want amqp", got)
	}
	if got := channelToGraphProtocol("search"); got != "search" {
		t.Errorf("channelToGraphProtocol(search)=%q, want search", got)
	}
	if got := channelToGraphMITRE("amqp"); got != "T1213" {
		t.Errorf("channelToGraphMITRE(amqp)=%q, want T1213", got)
	}
	if got := channelToGraphMITRE("search"); got != "T1530" {
		t.Errorf("channelToGraphMITRE(search)=%q, want T1530", got)
	}
	wrapSnap := engine.Snapshot{
		At: t0,
		Active: []engine.CampaignSummary{
			{
				ID: "c-wrap", State: "active", Steps: 2,
				Workers: []engine.WorkerSummary{{ID: "w1", IP: "198.51.100.70", Requests: 2}},
				Tokens: []engine.TokenSummary{
					{TokenID: "ht-wrap-amqp", Channel: "amqp", OriginWorkerID: "w1"},
					{TokenID: "ht-wrap-search", Channel: "search", OriginWorkerID: "w1"},
				},
			},
		},
	}
	wrapG := BuildAttackGraphFromSnapshot(wrapSnap, AttackGraphOptions{})
	assertGraphInvariants(t, wrapG, DefaultAttackGraphMaxNodes)
	wrapIDs := map[string]bool{}
	for _, n := range wrapG.Nodes {
		wrapIDs[n.ID] = true
	}
	for _, want := range []string{"protocol:amqp", "protocol:search", "channel:amqp", "channel:search", "mitre:T1213", "mitre:T1530"} {
		if !wrapIDs[want] {
			t.Errorf("ring-wrap channel projection missing %s (got %v)", want, wrapIDs)
		}
	}
}

func TestConsoleTAXII2EndpointsAndContracts(t *testing.T) {
	c, _, _ := newTestConsole(t)
	auth := http.Header{
		"Authorization": {"Bearer " + testKey},
		"Accept":        {TAXIIMediaType},
	}

	wantColID := strings.TrimPrefix(engine.STIXID("collection", "taxii2:collection:ouroboros-verdicts"), "collection--")
	if TAXIIVerdictsCollectionID != wantColID || len(wantColID) != 36 {
		t.Fatalf("unexpected deterministic UUIDv5 collection ID: got %q, want %q", TAXIIVerdictsCollectionID, wantColID)
	}

	// 1. GET /control/taxii2/ — Discovery
	rDisc := doGet(c, "GET", "/control/taxii2/", auth)
	if rDisc.Code != 200 || rDisc.Header().Get("Content-Type") != TAXIIMediaType {
		t.Fatalf("discovery failed: code=%d ct=%q body=%s", rDisc.Code, rDisc.Header().Get("Content-Type"), rDisc.Body.String())
	}
	var disc TAXIIDiscovery
	if err := json.Unmarshal(rDisc.Body.Bytes(), &disc); err != nil {
		t.Fatalf("decode discovery: %v", err)
	}
	if disc.Title == "" || disc.Description == "" || disc.Default != "/control/taxii2/api/" || len(disc.APIRoots) != 1 || disc.APIRoots[0] != "/control/taxii2/api/" {
		t.Fatalf("unexpected discovery payload: %+v", disc)
	}

	// 2. GET /control/taxii2/api/ — API Root
	rRoot := doGet(c, "GET", "/control/taxii2/api/", auth)
	if rRoot.Code != 200 || rRoot.Header().Get("Content-Type") != TAXIIMediaType {
		t.Fatalf("api root failed: code=%d ct=%q", rRoot.Code, rRoot.Header().Get("Content-Type"))
	}
	var root TAXIIAPIRoot
	if err := json.Unmarshal(rRoot.Body.Bytes(), &root); err != nil {
		t.Fatalf("decode api root: %v", err)
	}
	if root.Title == "" || root.Description == "" || root.MaxContentLength != 10485760 || len(root.Versions) != 1 || root.Versions[0] != TAXIIMediaType {
		t.Fatalf("unexpected api root payload: %+v", root)
	}

	// 3. GET /control/taxii2/api/collections/ — Collections list
	rCols := doGet(c, "GET", "/control/taxii2/api/collections/", auth)
	if rCols.Code != 200 || rCols.Header().Get("Content-Type") != TAXIIMediaType {
		t.Fatalf("collections failed: code=%d ct=%q", rCols.Code, rCols.Header().Get("Content-Type"))
	}
	var cols TAXIICollections
	if err := json.Unmarshal(rCols.Body.Bytes(), &cols); err != nil {
		t.Fatalf("decode collections: %v", err)
	}
	if len(cols.Collections) != 1 {
		t.Fatalf("expected 1 collection, got %+v", cols.Collections)
	}
	col := cols.Collections[0]
	if col.ID != wantColID || col.Title != "ouroboros-verdicts" || !col.CanRead || col.CanWrite || len(col.MediaTypes) != 1 || col.MediaTypes[0] != engine.STIXMediaType {
		t.Fatalf("unexpected collection metadata: %+v", col)
	}

	// 4. GET /control/taxii2/api/collections/<id>/ — Single collection (UUIDv5 and alias)
	for _, id := range []string{wantColID, "ouroboros-verdicts"} {
		rCol := doGet(c, "GET", "/control/taxii2/api/collections/"+id+"/", auth)
		if rCol.Code != 200 || rCol.Header().Get("Content-Type") != TAXIIMediaType {
			t.Fatalf("collection detail (%s) failed: code=%d ct=%q", id, rCol.Code, rCol.Header().Get("Content-Type"))
		}
		var detail TAXIICollection
		if err := json.Unmarshal(rCol.Body.Bytes(), &detail); err != nil {
			t.Fatalf("decode collection detail: %v", err)
		}
		if detail.ID != wantColID || !detail.CanRead || detail.CanWrite {
			t.Fatalf("unexpected collection detail (%s): %+v", id, detail)
		}
	}

	// Unknown collection IDs & unknown TAXII sub-paths -> TAXII 2.1 standard Error JSON 404.
	for _, unknownPath := range []string{
		"/control/taxii2",
		"/control/taxii2/api",
		"/control/taxii2/unknown/",
		"/control/taxii2/api/collections/does-not-exist/",
		"/control/taxii2/api/collections/00000000-0000-0000-0000-000000000000/",
		"/control/taxii2/api/collections/does-not-exist/objects/",
		"/control/taxii2/api/collections/does-not-exist/objects/?bad=1",
		"/control/taxii2/api/collections/" + wantColID + "/manifest/",
	} {
		rec := doGet(c, "GET", unknownPath, auth)
		if rec.Code != 404 || rec.Header().Get("Content-Type") != TAXIIMediaType {
			t.Fatalf("GET %s: got code=%d ct=%q, want 404 + TAXII media type", unknownPath, rec.Code, rec.Header().Get("Content-Type"))
		}
		if rec.Header().Get("ETag") != "" {
			t.Fatalf("GET %s: unexpected ETag on 404", unknownPath)
		}
		var txErr TAXIIError
		if err := json.Unmarshal(rec.Body.Bytes(), &txErr); err != nil {
			t.Fatalf("GET %s: invalid TAXII error JSON: %v", unknownPath, err)
		}
		if txErr.Title == "" || txErr.HTTPStatus != "404" {
			t.Fatalf("GET %s: unexpected TAXII error payload: %+v", unknownPath, txErr)
		}
	}

	// 5. GET /control/taxii2/api/collections/<id>/objects/ — initial baseline objects (identity + infrastructure)
	rObj := doGet(c, "GET", "/control/taxii2/api/collections/"+wantColID+"/objects/", auth)
	if rObj.Code != 200 || rObj.Header().Get("Content-Type") != TAXIIMediaType {
		t.Fatalf("objects failed: code=%d ct=%q", rObj.Code, rObj.Header().Get("Content-Type"))
	}
	var env TAXIIEnvelope
	if err := json.Unmarshal(rObj.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	if env.More || env.Next != "" || len(env.Objects) != 2 {
		t.Fatalf("unexpected baseline envelope: more=%v next=%q count=%d", env.More, env.Next, len(env.Objects))
	}
	if rObj.Header().Get("X-TAXII-Date-Added-First") == "" || rObj.Header().Get("X-TAXII-Date-Added-Last") == "" {
		t.Fatal("expected X-TAXII-Date-Added-First/Last on non-empty envelope")
	}
}

func TestConsoleTAXII2AuthFirstAndZeroLeakage(t *testing.T) {
	c, _, _ := newTestConsole(t)
	auth := http.Header{"Authorization": {"Bearer " + testKey}}
	validObjPath := "/control/taxii2/api/collections/" + TAXIIVerdictsCollectionID + "/objects/"

	// Fetch a real ETag first so we can verify unauthenticated If-None-Match never leaks 304/ETag.
	rPrime := doGet(c, "GET", validObjPath, auth)
	if rPrime.Code != 200 {
		t.Fatalf("prime failed: %d", rPrime.Code)
	}
	realETag := rPrime.Header().Get("ETag")
	if !strings.HasPrefix(realETag, `W/"taxii2-v1-`) {
		t.Fatalf("unexpected TAXII ETag: %q", realETag)
	}

	// Exhaust rate limiter via authenticated requests to verify unauthenticated still gets 401 (never 429).
	c.SetTAXII2RateLimit(1, time.Minute)
	if rec := doGet(c, "GET", "/control/taxii2/", auth); rec.Code != 200 {
		t.Fatalf("expected 200 before limit, got %d", rec.Code)
	}
	if rec := doGet(c, "GET", "/control/taxii2/", auth); rec.Code != 429 {
		t.Fatalf("expected 429 once limited, got %d", rec.Code)
	}

	unauthCases := []struct {
		name string
		path string
		hdr  http.Header
		want int
	}{
		{"discovery_no_auth", "/control/taxii2/", nil, 401},
		{"discovery_no_slash_no_auth", "/control/taxii2", nil, 401},
		{"api_root_no_auth", "/control/taxii2/api/", nil, 401},
		{"collections_no_auth", "/control/taxii2/api/collections/", nil, 401},
		{"unknown_collection_no_auth", "/control/taxii2/api/collections/nonexistent/", nil, 401},
		{"unknown_objects_query_no_auth", "/control/taxii2/api/collections/nonexistent/objects/?limit=10", nil, 401},
		{"valid_objects_bad_query_no_auth", validObjPath + "?bad=1", nil, 401},
		{"bad_accept_no_auth", "/control/taxii2/", http.Header{"Accept": {"text/xml"}}, 401},
		{"etag_no_auth", validObjPath, http.Header{"If-None-Match": {realETag}}, 401},
		{"wrong_bearer", "/control/taxii2/", http.Header{"Authorization": {"Bearer wrong-key"}}, 401},
		{"duplicate_auth_header", "/control/taxii2/", http.Header{"Authorization": {"Bearer " + testKey, "Bearer " + testKey}}, 401},
		{"bad_origin_403", "/control/taxii2/", http.Header{"Authorization": {"Bearer " + testKey}, "Origin": {"http://evil.invalid"}}, 403},
		{"cross_site_403", "/control/taxii2/", http.Header{"Authorization": {"Bearer " + testKey}, "Sec-Fetch-Site": {"cross-site"}}, 403},
	}
	for _, tc := range unauthCases {
		rec := doGet(c, "GET", tc.path, tc.hdr)
		if rec.Code != tc.want {
			t.Errorf("%s (%s): got %d, want %d (body=%q)", tc.name, tc.path, rec.Code, tc.want, rec.Body.String())
		}
		if rec.Header().Get("ETag") != "" {
			t.Errorf("%s: leaked ETag %q before auth", tc.name, rec.Header().Get("ETag"))
		}
		if rec.Header().Get("Retry-After") != "" {
			t.Errorf("%s: leaked Retry-After %q before auth", tc.name, rec.Header().Get("Retry-After"))
		}
		if strings.Contains(rec.Body.String(), testKey) {
			t.Errorf("%s: leaked bearer key", tc.name)
		}
	}
}

func TestConsoleTAXII2AcceptNegotiationMatrix(t *testing.T) {
	c, _, _ := newTestConsole(t)

	allowHeaders := []string{
		"",
		"   ",
		"*/*",
		"application/*",
		"application/json",
		"application/taxii+json",
		"application/taxii+json;version=2.1",
		`application/taxii+json; version="2.1"`,
		"APPLICATION/TAXII+JSON; VERSION=2.1",
		"application/taxii+json;version=2.1;charset=utf-8",
		"text/html, application/taxii+json;version=2.1;q=0.9",
		"text/xml, application/json;q=0.5",
		"application/taxii+json;version=2.0, application/taxii+json;version=2.1",
		"text/html, application/xhtml+xml, application/xml;q=0.9, */*;q=0.8",
	}
	for _, acc := range allowHeaders {
		hdr := http.Header{"Authorization": {"Bearer " + testKey}}
		if acc != "" {
			hdr.Set("Accept", acc)
		}
		rec := doGet(c, "GET", "/control/taxii2/", hdr)
		if rec.Code != 200 {
			t.Errorf("Accept=%q: got %d, want 200 (body=%s)", acc, rec.Code, rec.Body.String())
		}
	}
	// Explicitly absent Accept header
	recAbsent := doGet(c, "GET", "/control/taxii2/", http.Header{"Authorization": {"Bearer " + testKey}})
	if recAbsent.Code != 200 {
		t.Fatalf("absent Accept: got %d, want 200", recAbsent.Code)
	}

	rejectHeaders := []string{
		"text/xml",
		"text/plain",
		"application/stix+json;version=2.1",
		"application/taxii+json;version=2.0",
		"application/taxii+json;version=2.1;q=0",
		"application/taxii+json;version=2.1;q=0.0",
		"application/taxii+json;version=2.1;q=0.000",
		"application/taxii+json;version=2.1;q=0, */*;q=1",
		"application/taxii+json;q=0, */*;q=0.5",
		"*/*;q=0",
		"application/taxii+json;version=2.1;q=1.5",
		"application/taxii+json;version=2.1;q=bad",
		"application/taxii+json;version=2.0;version=2.1",
		",",
		";",
	}
	for _, acc := range rejectHeaders {
		hdr := http.Header{
			"Authorization": {"Bearer " + testKey},
			"Accept":        {acc},
		}
		// Even targeting an unknown collection ID, step 3 (Accept 406) must precede step 4 (404).
		rec := doGet(c, "GET", "/control/taxii2/api/collections/unknown/", hdr)
		if rec.Code != 406 || rec.Header().Get("Content-Type") != TAXIIMediaType {
			t.Errorf("Accept=%q: got code=%d ct=%q, want 406 + TAXII media type", acc, rec.Code, rec.Header().Get("Content-Type"))
		}
		var txErr TAXIIError
		if err := json.Unmarshal(rec.Body.Bytes(), &txErr); err != nil || txErr.HTTPStatus != "406" {
			t.Errorf("Accept=%q: unexpected TAXII error JSON: err=%v payload=%+v", acc, err, txErr)
		}
	}
}

func TestConsoleTAXII2MethodsQueriesPaginationAndETag(t *testing.T) {
	c, s, now := newTestConsole(t)
	auth := http.Header{
		"Authorization": {"Bearer " + testKey},
		"Accept":        {TAXIIMediaType},
	}
	colPath := "/control/taxii2/api/collections/" + TAXIIVerdictsCollectionID + "/"
	objPath := colPath + "objects/"

	// 1. Non-GET methods strictly return 405 + Allow: GET across all 5 endpoints.
	for _, ep := range []string{"/control/taxii2/", "/control/taxii2/api/", "/control/taxii2/api/collections/", colPath, objPath} {
		for _, m := range []string{"POST", "PUT", "DELETE", "PATCH", "HEAD"} {
			rec := doGet(c, m, ep, auth)
			if rec.Code != 405 || rec.Header().Get("Allow") != "GET" {
				t.Errorf("%s %s: got code=%d allow=%q, want 405 + GET", m, ep, rec.Code, rec.Header().Get("Allow"))
			}
		}
	}

	// 2. Non-objects TAXII endpoints strictly reject any query string with 400.
	for _, ep := range []string{
		"/control/taxii2/?limit=10",
		"/control/taxii2/?",
		"/control/taxii2/api/?limit=10",
		"/control/taxii2/api/collections/?limit=10",
		colPath + "?limit=10",
		objPath + "?",
	} {
		rec := doGet(c, "GET", ep, auth)
		if rec.Code != 400 {
			t.Errorf("GET %s: got %d, want 400", ep, rec.Code)
		}
	}

	// 3. Invalid objects queries strictly return 400 TAXII 2.1 error JSON.
	badQueries := []string{
		"limit=0",
		"limit=01",
		"limit=501",
		"limit=-5",
		"limit=+5",
		"next=00",
		"next=01",
		"next=100001",
		"next=-1",
		"added_after=not-a-timestamp",
		"added_after=2026-12-28T08:00:00,5Z",
		"added_after=2026-12-28T08:00:00z",
		"added_after=2026-12-28T08:00:00%20Z",
		"type=",
		"type=a",
		"type=Indicator",
		"type=indicator,",
		"type=a1,a2,a3,a4,a5,a6,a7,a8,a9",
		"type=" + strings.Repeat("a", 33),
		"limit=10&limit=20",
		"next=0&next=1",
		"type=indicator&type=identity",
		"foo=bar",
		"match[type]=indicator",
		"limit=10;next=0",
		"limit=10&",
		"&limit=10",
		"type=" + strings.Repeat("a,", 260),
	}
	for _, q := range badQueries {
		rec := doGet(c, "GET", objPath+"?"+q, auth)
		if rec.Code != 400 || rec.Header().Get("Content-Type") != TAXIIMediaType {
			t.Errorf("bad query %q: got code=%d ct=%q, want 400 + TAXII media type", q, rec.Code, rec.Header().Get("Content-Type"))
		}
		var txErr TAXIIError
		if err := json.Unmarshal(rec.Body.Bytes(), &txErr); err != nil || txErr.HTTPStatus != "400" {
			t.Errorf("bad query %q: unexpected error payload: err=%v %+v", q, err, txErr)
		}
	}

	// 4. Seed 2 campaigns at distinct timestamps (t0+5s and t0+15s) with IPv4 and IPv6 workers.
	*now = now.Add(5 * time.Second)
	tCamp1 := *now
	if _, err := s.Execute(engine.RequestMeta{IP: "198.51.100.11", UserAgent: "taxii-1", Method: "GET", Path: "/.env"}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/.env")
		tx.MintLureToken(scene.ChannelEnv, "bootstrap", 0)
		return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	}); err != nil {
		t.Fatal(err)
	}

	*now = now.Add(10 * time.Second)
	tCamp2 := *now
	if _, err := s.Execute(engine.RequestMeta{IP: "2001:db8::22", UserAgent: "taxii-2", Method: "GET", Path: "/.env"}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/.env")
		tx.MintLureToken(scene.ChannelEnv, "bootstrap", 0)
		return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	}); err != nil {
		t.Fatal(err)
	}

	// Full unpaginated objects fetch: 2 (identity+infra) + 2 SCOs (ipv4+ipv6) + 2*4 campaign objects = 12 objects.
	rAll := doGet(c, "GET", objPath, auth)
	if rAll.Code != 200 {
		t.Fatalf("full objects failed: %d %s", rAll.Code, rAll.Body.String())
	}
	var allEnv TAXIIEnvelope
	if err := json.Unmarshal(rAll.Body.Bytes(), &allEnv); err != nil {
		t.Fatalf("decode full envelope: %v", err)
	}
	if allEnv.More || allEnv.Next != "" || len(allEnv.Objects) != 12 {
		t.Fatalf("expected 12 objects, got len=%d more=%v next=%q", len(allEnv.Objects), allEnv.More, allEnv.Next)
	}
	firstHdr := rAll.Header().Get("X-TAXII-Date-Added-First")
	lastHdr := rAll.Header().Get("X-TAXII-Date-Added-Last")
	if firstHdr == "" || lastHdr == "" {
		t.Fatalf("missing Date-Added headers: first=%q last=%q", firstHdr, lastHdr)
	}
	// Verify SCOs (ipv4-addr/ipv6-addr without created/modified) inherited baseTime (placed before tCamp1 objects).
	seenSCOAtBase := 0
	for i := 0; i < 4; i++ {
		if allEnv.Objects[i].Type == "ipv4-addr" || allEnv.Objects[i].Type == "ipv6-addr" {
			seenSCOAtBase++
		}
	}
	if seenSCOAtBase != 2 {
		t.Fatalf("expected both SCOs sorted at baseTime among first 4 objects, got first 4 types: %s, %s, %s, %s",
			allEnv.Objects[0].Type, allEnv.Objects[1].Type, allEnv.Objects[2].Type, allEnv.Objects[3].Type)
	}

	// 5. Pagination walk with limit=5 across pages must match allEnv.Objects identically.
	var walked []engine.STIXObject
	cursor := ""
	pages := 0
	for {
		q := "limit=5"
		if cursor != "" {
			q += "&next=" + cursor
		}
		rec := doGet(c, "GET", objPath+"?"+q, auth)
		if rec.Code != 200 {
			t.Fatalf("page %d (%s) failed: %d", pages, q, rec.Code)
		}
		var pageEnv TAXIIEnvelope
		if err := json.Unmarshal(rec.Body.Bytes(), &pageEnv); err != nil {
			t.Fatalf("decode page %d: %v", pages, err)
		}
		walked = append(walked, pageEnv.Objects...)
		pages++
		if !pageEnv.More {
			if pageEnv.Next != "" {
				t.Fatalf("final page had non-empty next=%q", pageEnv.Next)
			}
			break
		}
		if pageEnv.Next == "" {
			t.Fatalf("more=true page %d missing next cursor", pages)
		}
		cursor = pageEnv.Next
		if pages > 10 {
			t.Fatal("pagination loop exceeded bound")
		}
	}
	if pages != 3 || len(walked) != len(allEnv.Objects) {
		t.Fatalf("pagination mismatch: pages=%d walked=%d want=%d", pages, len(walked), len(allEnv.Objects))
	}
	for i := range walked {
		if walked[i].ID != allEnv.Objects[i].ID {
			t.Fatalf("paginated order mismatch at %d: got %s, want %s", i, walked[i].ID, allEnv.Objects[i].ID)
		}
	}

	// 6. added_after strict dateAdded.After filtering (including URL-encoded %3A and %2B).
	rAfter1 := doGet(c, "GET", objPath+"?added_after="+tCamp1.Format(time.RFC3339), auth)
	if rAfter1.Code != 200 {
		t.Fatalf("added_after tCamp1 failed: %d %s", rAfter1.Code, rAfter1.Body.String())
	}
	var envAfter1 TAXIIEnvelope
	_ = json.Unmarshal(rAfter1.Body.Bytes(), &envAfter1)
	if len(envAfter1.Objects) != 4 {
		t.Fatalf("expected strictly 4 objects after tCamp1 (camp2 only), got %d", len(envAfter1.Objects))
	}
	// Passing X-TAXII-Date-Added-Last as added_after yields empty page without Date-Added headers.
	encodedLast := strings.ReplaceAll(lastHdr, ":", "%3A")
	rEmpty := doGet(c, "GET", objPath+"?added_after="+encodedLast, auth)
	if rEmpty.Code != 200 {
		t.Fatalf("added_after lastHdr failed: %d %s", rEmpty.Code, rEmpty.Body.String())
	}
	var envEmpty TAXIIEnvelope
	_ = json.Unmarshal(rEmpty.Body.Bytes(), &envEmpty)
	if len(envEmpty.Objects) != 0 || envEmpty.More || envEmpty.Next != "" {
		t.Fatalf("expected empty envelope after lastHdr, got %+v", envEmpty)
	}
	if rEmpty.Header().Get("X-TAXII-Date-Added-First") != "" || rEmpty.Header().Get("X-TAXII-Date-Added-Last") != "" {
		t.Fatal("empty TAXII envelope must not emit X-TAXII-Date-Added-* headers")
	}
	// Offset timezone with %2B and %3A (tCamp1 in +02:00 is the exact same instant -> strict After returns 4 camp2 objects).
	tzStr := strings.ReplaceAll(strings.ReplaceAll(tCamp1.In(time.FixedZone("UTC+2", 2*3600)).Format(time.RFC3339), ":", "%3A"), "+", "%2B")
	rAfterTZ := doGet(c, "GET", objPath+"?added_after="+tzStr, auth)
	if rAfterTZ.Code != 200 {
		t.Fatalf("added_after tz encoded failed: %d %s", rAfterTZ.Code, rAfterTZ.Body.String())
	}
	var envAfterTZ TAXIIEnvelope
	_ = json.Unmarshal(rAfterTZ.Body.Bytes(), &envAfterTZ)
	if len(envAfterTZ.Objects) != 4 {
		t.Fatalf("expected 4 objects for tz-encoded added_after, got %d", len(envAfterTZ.Objects))
	}
	_ = tCamp2

	// 7. type filter (single, multi, percent-encoded %2C, canonical ETag match).
	rInd := doGet(c, "GET", objPath+"?type=indicator", auth)
	var envInd TAXIIEnvelope
	_ = json.Unmarshal(rInd.Body.Bytes(), &envInd)
	if rInd.Code != 200 || len(envInd.Objects) != 2 {
		t.Fatalf("type=indicator: code=%d count=%d, want 2", rInd.Code, len(envInd.Objects))
	}
	rMultiA := doGet(c, "GET", objPath+"?type=indicator,observed-data", auth)
	rMultiB := doGet(c, "GET", objPath+"?type=observed-data%2Cindicator", auth)
	var envMulti TAXIIEnvelope
	_ = json.Unmarshal(rMultiA.Body.Bytes(), &envMulti)
	if rMultiA.Code != 200 || len(envMulti.Objects) != 4 {
		t.Fatalf("type=indicator,observed-data: code=%d count=%d, want 4", rMultiA.Code, len(envMulti.Objects))
	}
	if rMultiA.Header().Get("ETag") != rMultiB.Header().Get("ETag") {
		t.Fatalf("canonical type order should produce identical ETag: %q vs %q", rMultiA.Header().Get("ETag"), rMultiB.Header().Get("ETag"))
	}

	// 8. Query-scoped weak ETag + If-None-Match -> 304, invalidated on query change or new event.
	tagAll := rAll.Header().Get("ETag")
	if !strings.HasPrefix(tagAll, `W/"taxii2-v1-`) {
		t.Fatalf("unexpected TAXII ETag format: %q", tagAll)
	}
	inm := auth.Clone()
	inm.Set("If-None-Match", tagAll)
	r304 := doGet(c, "GET", objPath, inm)
	if r304.Code != 304 || r304.Body.Len() != 0 || r304.Header().Get("ETag") != tagAll {
		t.Fatalf("expected 304 Not Modified, got code=%d bodyLen=%d etag=%q", r304.Code, r304.Body.Len(), r304.Header().Get("ETag"))
	}
	// Different query with old ETag must return 200 with a distinct ETag.
	rDiffQ := doGet(c, "GET", objPath+"?limit=5", inm)
	if rDiffQ.Code != 200 || rDiffQ.Header().Get("ETag") == tagAll {
		t.Fatalf("different query with old ETag should return 200 + new ETag, got code=%d etag=%q", rDiffQ.Code, rDiffQ.Header().Get("ETag"))
	}
	// New event changes snapStamp -> old ETag returns 200.
	*now = now.Add(5 * time.Second)
	if _, err := s.Execute(engine.RequestMeta{IP: "203.0.113.33", UserAgent: "taxii-3", Method: "GET", Path: "/.env"}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/.env")
		return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	}); err != nil {
		t.Fatal(err)
	}
	rFresh := doGet(c, "GET", objPath, inm)
	if rFresh.Code != 200 || rFresh.Header().Get("ETag") == tagAll {
		t.Fatalf("expected fresh 200 after new event, got code=%d etag=%q", rFresh.Code, rFresh.Header().Get("ETag"))
	}
}

func TestConsoleTAXII2RateLimitAndConcurrency(t *testing.T) {
	c, s, _ := newTestConsole(t)
	auth := http.Header{
		"Authorization": {"Bearer " + testKey},
		"Accept":        {TAXIIMediaType},
	}

	c.SetTAXII2RateLimit(3, time.Minute)
	for i := 0; i < 3; i++ {
		if rec := doGet(c, "GET", "/control/taxii2/", auth); rec.Code != 200 {
			t.Fatalf("req %d: got %d, want 200", i+1, rec.Code)
		}
	}
	// 4th request exceeds limit -> 429 + Retry-After: 1 + TAXII Error JSON (even with bad Accept, step 2 precedes step 3).
	badAcc := auth.Clone()
	badAcc.Set("Accept", "text/xml")
	r429 := doGet(c, "GET", "/control/taxii2/", badAcc)
	if r429.Code != 429 || r429.Header().Get("Retry-After") != "1" || r429.Header().Get("Content-Type") != TAXIIMediaType {
		t.Fatalf("expected 429 + Retry-After: 1 + TAXII media type, got code=%d retry=%q ct=%q",
			r429.Code, r429.Header().Get("Retry-After"), r429.Header().Get("Content-Type"))
	}
	var txErr TAXIIError
	if err := json.Unmarshal(r429.Body.Bytes(), &txErr); err != nil || txErr.ErrorCode != "rate_limit_exceeded" || txErr.HTTPStatus != "429" {
		t.Fatalf("unexpected 429 TAXII error payload: err=%v %+v", err, txErr)
	}

	// Non-positive values clamp back to defaults (120 req / 10s).
	c.SetTAXII2RateLimit(0, 0)
	if rec := doGet(c, "GET", "/control/taxii2/", auth); rec.Code != 200 {
		t.Fatalf("expected 200 after reset to defaults, got %d", rec.Code)
	}

	// Concurrent reads + store writes under -race.
	c.SetTAXII2RateLimit(1000, time.Minute)
	var wg sync.WaitGroup
	paths := []string{
		"/control/taxii2/",
		"/control/taxii2/api/",
		"/control/taxii2/api/collections/",
		"/control/taxii2/api/collections/" + TAXIIVerdictsCollectionID + "/",
		"/control/taxii2/api/collections/" + TAXIIVerdictsCollectionID + "/objects/?limit=20&type=indicator,observed-data",
	}
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for i := 0; i < 15; i++ {
				rec := doGet(c, "GET", paths[(idx+i)%len(paths)], auth)
				if rec.Code != 200 {
					t.Errorf("concurrent TAXII GET failed: code=%d", rec.Code)
				}
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			_, _ = s.Execute(engine.RequestMeta{
				IP: fmt.Sprintf("198.51.100.%d", 80+i), UserAgent: "race", Method: "GET", Path: "/.env",
			}, func(tx *engine.Tx) engine.ActionResult {
				tx.MarkReconLure("/.env")
				return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
			})
		}
	}()
	wg.Wait()
}

func TestConsoleAttackGraphCanaryChannelMapping(t *testing.T) {
	if got := channelToGraphMITRE("canary"); got != "T1552.001" {
		t.Fatalf("channelToGraphMITRE(canary) = %q, want T1552.001", got)
	}
	if got := channelToGraphProtocol("canary"); got != "canary" {
		t.Fatalf("channelToGraphProtocol(canary) = %q, want canary", got)
	}

	t0 := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	snap := engine.Snapshot{
		At:      t0,
		Started: t0,
		Active: []engine.CampaignSummary{
			{
				ID:             "CANARY-01",
				State:          "active",
				Steps:          1,
				WorkerCount:    1,
				TokensRedeemed: 1,
				Workers:        []engine.WorkerSummary{{ID: "wk-canary-1", IP: "198.51.100.99", Requests: 1}},
				Tokens: []engine.TokenSummary{
					{
						TokenID:        "ht-canary-0001",
						Channel:        "canary",
						OriginWorkerID: "",
						RedeemedCount:  1,
						LastRedeemer:   "wk-canary-1",
					},
				},
			},
		},
	}
	g := BuildAttackGraphFromSnapshot(snap, AttackGraphOptions{})
	assertGraphInvariants(t, g, DefaultAttackGraphMaxNodes)
	ids := map[string]bool{}
	for _, n := range g.Nodes {
		ids[n.ID] = true
	}
	for _, want := range []string{"protocol:canary", "channel:canary", "mitre:T1552.001", "mitre:T1078"} {
		if !ids[want] {
			t.Errorf("canary attack graph missing node %q (got %v)", want, ids)
		}
	}
}

func TestAttackGraphGRPCAndSpoofGuard(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)

	// 1. gRPC attribution via route_kind, method, path, and grpc-client/ UA.
	grpcCases := []struct {
		name string
		ev   engine.Event
	}{
		{"route_kind", engine.Event{Seq: 1, CampaignID: "c-grpc", WorkerID: "w1", IP: "203.0.113.71", RouteKind: "grpc_decoy"}},
		{"method", engine.Event{Seq: 1, CampaignID: "c-grpc", WorkerID: "w1", IP: "203.0.113.72", Method: "GRPC"}},
		{"path_root", engine.Event{Seq: 1, CampaignID: "c-grpc", WorkerID: "w1", IP: "203.0.113.73", Path: "/grpc"}},
		{"path_rpc", engine.Event{Seq: 1, CampaignID: "c-grpc", WorkerID: "w1", IP: "203.0.113.74", Path: "/grpc/rpc"}},
		{"path_reflection", engine.Event{Seq: 1, CampaignID: "c-grpc", WorkerID: "w1", IP: "203.0.113.75", Path: "/grpc/reflection"}},
		{"ua_only", engine.Event{Seq: 1, CampaignID: "c-grpc", WorkerID: "w1", IP: "203.0.113.76", Method: "POST", Path: "/unknown", UserAgent: "grpc-client/grpcurl-1.9"}},
	}
	for _, tc := range grpcCases {
		snap := engine.Snapshot{
			At: t0,
			Active: []engine.CampaignSummary{
				{ID: "c-grpc", State: "active", Steps: 1, Workers: []engine.WorkerSummary{{ID: "w1", IP: tc.ev.IP, Requests: 1}}},
			},
			Events: []engine.Event{tc.ev},
		}
		g := BuildAttackGraphFromSnapshot(snap, AttackGraphOptions{})
		assertGraphInvariants(t, g, DefaultAttackGraphMaxNodes)
		ids := map[string]bool{}
		for _, n := range g.Nodes {
			ids[n.ID] = true
		}
		if !ids["protocol:grpc"] || !ids["mitre:T1213"] {
			t.Errorf("grpc case %s: expected protocol:grpc + mitre:T1213, got %v", tc.name, ids)
		}
	}

	// 2. Spoofed grpc-client/ UA on an explicit Search or Vault endpoint MUST NOT hijack protocol away from search/vault.
	for _, tc := range []struct {
		name      string
		path      string
		routeKind string
		wantProto string
		wantMITRE string
	}{
		{"spoof_search", "/audit-2026/_search", "search_query", "protocol:search", "mitre:T1530"},
		{"spoof_vault", "/v1/secret/data/prod", "vault_secret_data", "protocol:vault", "mitre:T1555.006"},
	} {
		spoofSnap := engine.Snapshot{
			At: t0,
			Active: []engine.CampaignSummary{
				{ID: "c-spoof-grpc", State: "active", Steps: 1, Workers: []engine.WorkerSummary{{ID: "w1", IP: "203.0.113.77", Requests: 1}}},
			},
			Events: []engine.Event{
				{Seq: 1, CampaignID: "c-spoof-grpc", WorkerID: "w1", IP: "203.0.113.77", UserAgent: "grpc-client/spoof", Method: "POST", Path: tc.path, RouteKind: tc.routeKind},
			},
		}
		spoofG := BuildAttackGraphFromSnapshot(spoofSnap, AttackGraphOptions{})
		spoofIDs := map[string]bool{}
		for _, n := range spoofG.Nodes {
			spoofIDs[n.ID] = true
		}
		if !spoofIDs[tc.wantProto] || spoofIDs["protocol:grpc"] || !spoofIDs[tc.wantMITRE] {
			t.Errorf("%s: spoofed grpc-client/ UA hijacked explicit protocol: got %v", tc.name, spoofIDs)
		}
	}

	// 3. Channel-level mapping and ring-wrap projection for ChannelGRPC ("grpc").
	if got := channelToGraphProtocol("grpc"); got != "grpc" {
		t.Fatalf("channelToGraphProtocol(grpc)=%q, want grpc", got)
	}
	if got := channelToGraphMITRE("grpc"); got != "T1213" {
		t.Fatalf("channelToGraphMITRE(grpc)=%q, want T1213", got)
	}
	wrapSnap := engine.Snapshot{
		At: t0,
		Active: []engine.CampaignSummary{
			{
				ID: "c-wrap-grpc", State: "active", Steps: 2,
				Workers: []engine.WorkerSummary{{ID: "w1", IP: "198.51.100.78", Requests: 2}},
				Tokens: []engine.TokenSummary{
					{TokenID: "ht-wrap-grpc", Channel: "grpc", OriginWorkerID: "w1", RedeemedCount: 1, LastRedeemer: "w2"},
				},
			},
		},
	}
	wrapG := BuildAttackGraphFromSnapshot(wrapSnap, AttackGraphOptions{})
	assertGraphInvariants(t, wrapG, DefaultAttackGraphMaxNodes)
	wrapIDs := map[string]bool{}
	for _, n := range wrapG.Nodes {
		wrapIDs[n.ID] = true
	}
	for _, want := range []string{"protocol:grpc", "channel:grpc", "mitre:T1213", "mitre:T1078"} {
		if !wrapIDs[want] {
			t.Errorf("ring-wrap grpc channel projection missing %s (got %v)", want, wrapIDs)
		}
	}
}

func TestTimelineEndpointSecurityRateLimitQueryAndETag(t *testing.T) {
	c, s, now := newTestConsole(t)
	auth := http.Header{"Authorization": {"Bearer " + testKey}}

	// 1. Strict HTTP method & pre-auth zero-leakage matrix (405, 401, 403).
	for _, tc := range []struct {
		method, path string
		hdr          http.Header
		body         string
		want         int
	}{
		{"POST", "/control/timeline", auth, "", 405},
		{"PUT", "/control/timeline", auth, "", 405},
		{"DELETE", "/control/timeline", auth, "", 405},
		{"HEAD", "/control/timeline", auth, "", 405},
		{"GET", "/control/timeline", nil, "", 401},
		{"GET", "/control/timeline?bad=1", nil, "", 401},
		{"GET", "/control/timeline?limit=0", nil, "", 401},
		{"GET", "/control/timeline", http.Header{"Authorization": {testKey}}, "", 401},
		{"GET", "/control/timeline", http.Header{"Authorization": {"Bearer " + testKey, "Bearer " + testKey}}, "", 401},
		{"GET", "/control/timeline", http.Header{"If-None-Match": {`W/"timeline-v1-abc-def"`}}, "", 401},
		{"GET", "/control/timeline", http.Header{"Authorization": {"Bearer " + testKey}, "Origin": {"http://evil.invalid"}}, "", 403},
		{"GET", "/control/timeline", http.Header{"Authorization": {"Bearer " + testKey}, "Sec-Fetch-Site": {"cross-site"}}, "", 403},
		{"GET", "/control/timeline?", auth, "", 400},
		{"GET", "/control/timeline", auth, "unexpected-body", 400},
		{"GET", "/control/timeline", http.Header{"Authorization": {"Bearer " + testKey}, "Origin": {"http://" + consoleHost}}, "", 200},
	} {
		var rec *httptest.ResponseRecorder
		if tc.body != "" {
			rec = doReqBody(c, tc.method, tc.path, tc.hdr, tc.body)
		} else {
			rec = doGet(c, tc.method, tc.path, tc.hdr)
		}
		if rec.Code != tc.want {
			t.Errorf("%s %s (body=%q): got %d, want %d", tc.method, tc.path, tc.body, rec.Code, tc.want)
		}
		if tc.want == 405 && rec.Header().Get("Allow") != http.MethodGet {
			t.Errorf("%s %s: Allow=%q, want GET", tc.method, tc.path, rec.Header().Get("Allow"))
		}
		if tc.want == 401 && rec.Header().Get("WWW-Authenticate") != `Bearer realm="Ouroboros"` {
			t.Errorf("%s %s: WWW-Authenticate=%q", tc.method, tc.path, rec.Header().Get("WWW-Authenticate"))
		}
		if rec.Code != 200 && rec.Header().Get("ETag") != "" {
			t.Errorf("%s %s leaked ETag %q on status %d", tc.method, tc.path, rec.Header().Get("ETag"), rec.Code)
		}
		if strings.Contains(rec.Body.String(), testKey) {
			t.Errorf("%s %s leaked bearer key", tc.method, tc.path)
		}
	}

	// 2. Zero-regex strict query validation matrix.
	for _, bad := range []string{
		"limit=0",
		"limit=01",
		"limit=501",
		"limit=-1",
		"limit=+10",
		"limit=",
		"limit=abc",
		"campaign=",
		"campaign=../etc/passwd",
		"campaign=a%20b",
		"campaign=<script>",
		"campaign=" + strings.Repeat("a", 129),
		"foo=bar",
		"campaign=a&campaign=b",
		"limit=10&limit=20",
		"campaign=a;limit=10",
		"campaign=a&",
		"&limit=10",
		"campaign=a=b",
		"campaign=a&limit=10&extra=1",
		strings.Repeat("x=1&", 200),
	} {
		rec := doGet(c, "GET", "/control/timeline?"+bad, auth)
		if rec.Code != 400 {
			t.Errorf("GET /control/timeline?%s: got %d, want 400", bad, rec.Code)
		}
		if rec.Header().Get("ETag") != "" {
			t.Errorf("GET /control/timeline?%s leaked ETag on 400", bad)
		}
	}
	for _, good := range []string{
		"",
		"?campaign=ARTEX-01",
		"?campaign=camp_01:prod.east-2",
		"?limit=1",
		"?limit=200",
		"?limit=500",
		"?campaign=ARTEX-01&limit=50",
		"?limit=25&campaign=SCAN-02",
	} {
		rec := doGet(c, "GET", "/control/timeline"+good, auth)
		if rec.Code != 200 {
			t.Errorf("GET /control/timeline%s: got %d, want 200", good, rec.Code)
		}
	}

	// 3. Seed telemetry, verify weak ETag W/"timeline-v1-<qhash>-<snapStamp>" and 304 behavior.
	var tok string
	out1, err := s.Execute(engine.RequestMeta{IP: "198.51.100.11", UserAgent: "tl-ua/1", Method: "GET", Path: "/.env"}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/.env")
		tok, _, _ = tx.MintLureToken(scene.ChannelEnv, "bootstrap", 0)
		return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatal(err)
	}
	*now = now.Add(250 * time.Millisecond)
	claims, fmtName, lag, ok := scene.VerifyAnyTokenWindow(s.EpochWindow(), tok)
	if !ok {
		t.Fatal("failed to verify minted token")
	}
	if _, err := s.RecordGRPCProbe(engine.GRPCProbe{
		RemoteIP:       "203.0.113.22",
		Authority:      "grpc.example.internal:50051",
		ClientTag:      "grpcurl-tl",
		Methods:        []string{"/acme.secrets.v1.VaultService/GetSecret"},
		TokenRedeemed:  true,
		TokenFormat:    fmtName,
		TokenEpochLag:  lag,
		RedeemedClaims: claims,
		FramesSeen:     4,
		StreamsSeen:    1,
		BytesWritten:   128,
	}); err != nil {
		t.Fatal(err)
	}

	r1 := doGet(c, "GET", "/control/timeline", auth)
	if r1.Code != 200 {
		t.Fatalf("GET /control/timeline: code=%d", r1.Code)
	}
	etag1 := r1.Header().Get("ETag")
	if !strings.HasPrefix(etag1, `W/"timeline-v1-`) || !strings.HasSuffix(etag1, `"`) {
		t.Fatalf("unexpected timeline ETag format: %q", etag1)
	}
	var rep TimelineReport
	if err := json.Unmarshal(r1.Body.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal timeline report: %v", err)
	}
	if rep.SchemaVersion != TimelineSchemaVersion || rep.Meta.EventCount != 2 || rep.Meta.LineageCount != 1 {
		t.Fatalf("unexpected timeline payload: schema=%q meta=%+v", rep.SchemaVersion, rep.Meta)
	}
	if !strings.Contains(r1.Body.String(), `"lineages"`) {
		t.Fatal("timeline JSON must serialize TokenLineages under key \"lineages\"")
	}
	if len(rep.TokenLineages) != 1 || !rep.TokenLineages[0].CrossWorker || !rep.TokenLineages[0].CrossProtocol || rep.TokenLineages[0].RelayMS != 250 {
		t.Fatalf("unexpected cross-worker/cross-protocol lineage: %+v", rep.TokenLineages)
	}

	// Repeat with matching If-None-Match -> 304 Not Modified.
	r304 := doGet(c, "GET", "/control/timeline", http.Header{
		"Authorization": {"Bearer " + testKey},
		"If-None-Match": {etag1},
	})
	if r304.Code != 304 || r304.Body.Len() != 0 || r304.Header().Get("ETag") != etag1 {
		t.Fatalf("expected 304 with matching ETag: code=%d bodyLen=%d etag=%q", r304.Code, r304.Body.Len(), r304.Header().Get("ETag"))
	}

	// Query-scoped ETag must differ when ?limit or ?campaign changes (returns 200, not 304).
	rDiff := doGet(c, "GET", "/control/timeline?campaign="+out1.CampaignID+"&limit=1", http.Header{
		"Authorization": {"Bearer " + testKey},
		"If-None-Match": {etag1},
	})
	if rDiff.Code != 200 || rDiff.Header().Get("ETag") == etag1 {
		t.Fatalf("expected 200 with query-scoped ETag: code=%d etag=%q vs %q", rDiff.Code, rDiff.Header().Get("ETag"), etag1)
	}
	var repLim TimelineReport
	if err := json.Unmarshal(rDiff.Body.Bytes(), &repLim); err != nil {
		t.Fatal(err)
	}
	if repLim.Meta.EventCount != 1 || repLim.Meta.TotalMatchedEvents != 2 || !repLim.Meta.Truncated || repLim.Meta.Limit != 1 || repLim.Meta.CampaignFilter != out1.CampaignID {
		t.Fatalf("unexpected filtered/truncated timeline meta: %+v", repLim.Meta)
	}

	// 4. Zero-goroutine rate limiter (429 + Retry-After: 1), strictly AFTER auth (unauthenticated still gets 401).
	c.SetTimelineRateLimit(3, time.Minute)
	for i := 0; i < 3; i++ {
		if rec := doGet(c, "GET", "/control/timeline", auth); rec.Code != 200 {
			t.Fatalf("rate limit request %d: got %d, want 200", i+1, rec.Code)
		}
	}
	r429 := doGet(c, "GET", "/control/timeline", auth)
	if r429.Code != 429 || r429.Header().Get("Retry-After") != "1" || !strings.Contains(r429.Body.String(), "rate_limit_exceeded") {
		t.Fatalf("expected 429 + Retry-After: 1, got code=%d retry=%q body=%q", r429.Code, r429.Header().Get("Retry-After"), r429.Body.String())
	}
	// Unauthenticated caller must STILL get 401 (never 429 rate-limit oracle).
	if rUnauth := doGet(c, "GET", "/control/timeline", nil); rUnauth.Code != 401 {
		t.Fatalf("unauthenticated caller got %d after rate limit exhaustion, want 401", rUnauth.Code)
	}

	// Reset rate limit to defaults and run concurrent race test.
	c.SetTimelineRateLimit(0, 0)
	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for i := 0; i < 12; i++ {
				path := "/control/timeline"
				if (idx+i)%2 == 1 {
					path = "/control/timeline?limit=50"
				}
				rec := doGet(c, "GET", path, auth)
				if rec.Code != 200 {
					t.Errorf("concurrent GET %s failed: code=%d", path, rec.Code)
				}
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 8; i++ {
			_, _ = s.Execute(engine.RequestMeta{
				IP: fmt.Sprintf("198.51.100.%d", 100+i), UserAgent: "race-tl", Method: "GET", Path: "/robots.txt",
			}, func(tx *engine.Tx) engine.ActionResult {
				tx.MarkReconLure("/robots.txt")
				return engine.ActionResult{Status: 200, RouteKind: "recon_robots", Body: []byte("ok")}
			})
		}
	}()
	wg.Wait()
}

func TestBuildTimelineKillChainLineagesPhasesTruncationAndRingWrap(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

	// 1. All 9 canonical kill-chain phases in shuffled input order -> must sort chronologically
	// and output PhaseSummary in exact canonical 9-phase order, plus mint -> relay -> redeem lineage.
	snap := engine.Snapshot{
		At:      t0.Add(9 * time.Second),
		Started: t0,
		Active: []engine.CampaignSummary{
			{
				ID:           "CAMP-ALPHA",
				State:        "active",
				Steps:        9,
				Depth:        5,
				WorkerCount:  3,
				Correlations: 2,
				Workers: []engine.WorkerSummary{
					{ID: "wk-1", IP: "198.51.100.1", Requests: 3},
					{ID: "wk-2", IP: "203.0.113.2", Requests: 3, CorrelatedVia: "ht-alpha-001"},
					{ID: "wk-3", IP: "192.0.2.3", Requests: 3, CorrelatedVia: "ht-alpha-001"},
				},
				Tokens: []engine.TokenSummary{
					{TokenID: "ht-alpha-001", Channel: "env", OriginWorkerID: "wk-1", IssuedAt: t0.Add(1 * time.Second), RedeemedCount: 2, LastRedeemer: "wk-3"},
				},
			},
			{
				ID:          "CAMP-BETA",
				State:       "active",
				Steps:       1,
				WorkerCount: 1,
				Workers:     []engine.WorkerSummary{{ID: "wk-b1", IP: "198.51.100.99", Requests: 1}},
			},
		},
		Events: []engine.Event{
			// Deliberately out of order to verify deterministic chronological sorting.
			{Seq: 9, At: t0.Add(8 * time.Second), CampaignID: "CAMP-ALPHA", WorkerID: "wk-3", IP: "192.0.2.3", Method: "DNS", Path: "/dns", RouteKind: "dns_decoy", HoneyTokenID: "ht-alpha-001", TokenAction: "redeemed", Signals: []string{engine.SignalMultiWorkerCorrelate}},
			{Seq: 1, At: t0.Add(0 * time.Second), CampaignID: "CAMP-ALPHA", WorkerID: "wk-1", IP: "198.51.100.1", Method: "GET", Path: "/robots.txt", RouteKind: "recon_robots", Signals: []string{engine.SignalReconLureHit}},
			{Seq: 8, At: t0.Add(7 * time.Second), CampaignID: "CAMP-ALPHA", WorkerID: "wk-3", IP: "192.0.2.3", Method: "SMTP", Path: "/smtp", RouteKind: "smtp_decoy"},
			{Seq: 2, At: t0.Add(1 * time.Second), CampaignID: "CAMP-ALPHA", WorkerID: "wk-1", IP: "198.51.100.1", Method: "GET", Path: "/.env", RouteKind: "recon_env", HoneyTokenID: "ht-alpha-001", TokenAction: "issued", Signals: []string{engine.SignalHoneyTokenIssued}},
			{Seq: 7, At: t0.Add(6 * time.Second), CampaignID: "CAMP-ALPHA", WorkerID: "wk-2", IP: "203.0.113.2", Method: "GRPC", Path: "/grpc/rpc", RouteKind: "grpc_decoy", HoneyTokenID: "ht-alpha-001", TokenAction: "redeemed", Signals: []string{engine.SignalMultiWorkerCorrelate}},
			{Seq: 3, At: t0.Add(2 * time.Second), CampaignID: "CAMP-ALPHA", WorkerID: "wk-1", IP: "198.51.100.1", Method: "POST", Path: "/api/v1/auth/login", RouteKind: "auth_login"},
			{Seq: 6, At: t0.Add(5 * time.Second), CampaignID: "CAMP-ALPHA", WorkerID: "wk-2", IP: "203.0.113.2", Method: "SSH", Path: "/ssh", RouteKind: "ssh_decoy"},
			{Seq: 4, At: t0.Add(3 * time.Second), CampaignID: "CAMP-ALPHA", WorkerID: "wk-1", IP: "198.51.100.1", Method: "LDAP", Path: "/ldap", RouteKind: "ldap_decoy"},
			{Seq: 5, At: t0.Add(4 * time.Second), CampaignID: "CAMP-ALPHA", WorkerID: "wk-2", IP: "203.0.113.2", Method: "POST", Path: "/containers/create", RouteKind: "container_api_create"},
			{Seq: 10, At: t0.Add(9 * time.Second), CampaignID: "CAMP-BETA", WorkerID: "wk-b1", IP: "198.51.100.99", Method: "GET", Path: "/openapi.json", RouteKind: "recon_openapi"},
		},
	}

	rep := BuildTimelineFromSnapshot(snap, TimelineOptions{CampaignID: "CAMP-ALPHA", Limit: 200})
	if rep.SchemaVersion != TimelineSchemaVersion {
		t.Fatalf("schema_version=%q, want %q", rep.SchemaVersion, TimelineSchemaVersion)
	}
	if len(rep.Campaigns) != 2 || rep.Campaigns[0] != "CAMP-ALPHA" || rep.Campaigns[1] != "CAMP-BETA" {
		t.Fatalf("unexpected campaigns list: %v", rep.Campaigns)
	}
	if rep.Meta.CampaignCount != 1 || rep.Meta.EventCount != 9 || rep.Meta.TotalMatchedEvents != 9 || rep.Meta.Truncated {
		t.Fatalf("unexpected meta: %+v", rep.Meta)
	}
	if rep.Meta.TotalDurationMS != 8000 {
		t.Fatalf("total_duration_ms=%d, want 8000", rep.Meta.TotalDurationMS)
	}

	// Verify exact canonical 9-phase order.
	wantPhases := []string{
		"reconnaissance",
		"credential_access",
		"initial_access",
		"discovery",
		"execution",
		"lateral_movement",
		"collection",
		"command_and_control",
		"exfiltration",
	}
	if len(rep.PhaseSummary) != len(wantPhases) {
		t.Fatalf("phase_summary count=%d, want 9 (%+v)", len(rep.PhaseSummary), rep.PhaseSummary)
	}
	for i, want := range wantPhases {
		if rep.PhaseSummary[i].Phase != want {
			t.Errorf("phase_summary[%d]=%q, want %q", i, rep.PhaseSummary[i].Phase, want)
		}
	}

	// Verify mint -> relay (grpc) -> redeem (dns) HoneyToken lineage.
	if len(rep.TokenLineages) != 1 {
		t.Fatalf("lineage count=%d, want 1", len(rep.TokenLineages))
	}
	lin := rep.TokenLineages[0]
	if lin.TokenID != "ht-alpha-001" || lin.Channel != "env" ||
		lin.MintedBy != "wk-1" || lin.MintedProtocol != "http" ||
		lin.RedeemedBy != "wk-3" || lin.RedeemedProtocol != "dns" ||
		lin.RelayMS != 7000 || !lin.CrossWorker || !lin.CrossProtocol {
		t.Fatalf("unexpected TokenLineage: %+v", lin)
	}
	if len(lin.Hops) != 3 || lin.Hops[0].Action != "mint" || lin.Hops[1].Action != "relay" || lin.Hops[2].Action != "redeem" {
		t.Fatalf("expected mint -> relay -> redeem hops, got %+v", lin.Hops)
	}
	if lin.Hops[1].Protocol != "grpc" || !lin.Hops[1].CrossWorker || !lin.Hops[1].CrossProtocol {
		t.Fatalf("expected grpc cross-worker/cross-protocol relay hop, got %+v", lin.Hops[1])
	}
	if rep.Events[6].Action != "relay" || rep.Events[6].Protocol != "grpc" {
		t.Fatalf("expected event #7 promoted to relay on grpc, got %+v", rep.Events[6])
	}

	// 2. Truncation check.
	truncRep := BuildTimelineFromSnapshot(snap, TimelineOptions{CampaignID: "CAMP-ALPHA", Limit: 4})
	if truncRep.Meta.EventCount != 4 || truncRep.Meta.TotalMatchedEvents != 9 || !truncRep.Meta.Truncated || truncRep.Meta.Limit != 4 {
		t.Fatalf("unexpected truncation meta: %+v", truncRep.Meta)
	}

	// 3. Ring-buffer wraparound resilience:
	// (a) Partial wrap: mint event evicted from snap.Events, only redeem event remains -> CampaignSummary.Tokens supplies origin/channel/issuedAt!
	partialWrapSnap := engine.Snapshot{
		At:          t0.Add(5 * time.Second),
		Started:     t0,
		Overwritten: 100,
		Active: []engine.CampaignSummary{
			{
				ID:          "CAMP-WRAP",
				State:       "active",
				WorkerCount: 2,
				Tokens: []engine.TokenSummary{
					{
						TokenID:        "ht-wrap-01",
						Channel:        "vault",
						OriginWorkerID: "wk-orig",
						IssuedAt:       t0.Add(1 * time.Second),
						RedeemedCount:  1,
						LastRedeemer:   "wk-grpc",
					},
				},
			},
		},
		Events: []engine.Event{
			{
				Seq:          500,
				At:           t0.Add(4 * time.Second),
				CampaignID:   "CAMP-WRAP",
				WorkerID:     "wk-grpc",
				IP:           "203.0.113.88",
				Method:       "GRPC",
				Path:         "/grpc/rpc",
				RouteKind:    "grpc_decoy",
				HoneyTokenID: "ht-wrap-01",
				TokenAction:  "redeemed",
				Signals:      []string{engine.SignalMultiWorkerCorrelate},
			},
		},
	}
	wrapRep := BuildTimelineFromSnapshot(partialWrapSnap, TimelineOptions{})
	if len(wrapRep.TokenLineages) != 1 {
		t.Fatalf("partial wrap lineages=%d, want 1", len(wrapRep.TokenLineages))
	}
	wlin := wrapRep.TokenLineages[0]
	if wlin.Channel != "vault" || wlin.MintedBy != "wk-orig" || wlin.MintedProtocol != "vault" ||
		wlin.RedeemedBy != "wk-grpc" || wlin.RedeemedProtocol != "grpc" ||
		wlin.RelayMS != 3000 || !wlin.CrossWorker || !wlin.CrossProtocol {
		t.Fatalf("partial wrap failed to preserve origin/channel/relay_ms: %+v", wlin)
	}
	if wrapRep.Events[0].TokenChannel != "vault" || !wrapRep.Events[0].CrossWorker || !wrapRep.Events[0].CrossProtocol {
		t.Fatalf("partial wrap event missing channel/cross flags: %+v", wrapRep.Events[0])
	}

	// (b) Full wrap: snap.Events completely empty -> CampaignSummary.Tokens STILL emits TokenLineage and zero null slices in JSON!
	fullWrapSnap := partialWrapSnap
	fullWrapSnap.Events = nil
	fullWrapRep := BuildTimelineFromSnapshot(fullWrapSnap, TimelineOptions{})
	if len(fullWrapRep.TokenLineages) != 1 || fullWrapRep.TokenLineages[0].Channel != "vault" || fullWrapRep.TokenLineages[0].MintedBy != "wk-orig" || !fullWrapRep.TokenLineages[0].CrossWorker {
		t.Fatalf("full wrap failed to preserve token lineage: %+v", fullWrapRep.TokenLineages)
	}
	rawJSON, err := json.Marshal(fullWrapRep)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawJSON), ":null") {
		t.Fatalf("timeline JSON contains null slice: %s", rawJSON)
	}

	// 4. Empty snapshot & offline ARTEX 16-step replay projection sanity check.
	emptyRep := BuildTimelineFromSnapshot(engine.Snapshot{}, TimelineOptions{})
	emptyRaw, err := json.Marshal(emptyRep)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(emptyRaw), ":null") {
		t.Fatalf("empty timeline JSON contains null slice: %s", emptyRaw)
	}

	demo, err := replay.Build()
	if err != nil {
		t.Fatal(err)
	}
	lastFrame := demo.Frames[len(demo.Frames)-1]
	demoTL := BuildTimelineFromSnapshot(lastFrame, TimelineOptions{})
	if demoTL.Meta.EventCount == 0 || demoTL.Meta.LineageCount == 0 || len(demoTL.PhaseSummary) == 0 {
		t.Fatalf("expected non-empty ARTEX 16-step timeline projection, got meta=%+v phases=%d", demoTL.Meta, len(demoTL.PhaseSummary))
	}
}

func TestAttackGraphMQTTAgentTrapAndSpoofGuards(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 14, 0, 0, 0, time.UTC)

	// 1. Canonical 28 protocols + 14 MITRE ATT&CK catalog invariants.
	if len(graphProtocolLabels) != 31 {
		t.Fatalf("len(graphProtocolLabels)=%d, want 31", len(graphProtocolLabels))
	}
	if len(graphMITRECatalog) != 14 {
		t.Fatalf("len(graphMITRECatalog)=%d, want 14", len(graphMITRECatalog))
	}
	if got := graphProtocolLabels["mqtt"]; got != "MQTT 3.1.1 IoT" {
		t.Fatalf("graphProtocolLabels[mqtt]=%q, want MQTT 3.1.1 IoT", got)
	}
	if got := graphProtocolLabels["agent_trap"]; got != "AI Agent Trap" {
		t.Fatalf("graphProtocolLabels[agent_trap]=%q, want AI Agent Trap", got)
	}
	if got := channelToGraphProtocol("mqtt"); got != "mqtt" {
		t.Fatalf("channelToGraphProtocol(mqtt)=%q, want mqtt", got)
	}
	if got := channelToGraphProtocol("agent_trap"); got != "agent_trap" {
		t.Fatalf("channelToGraphProtocol(agent_trap)=%q, want agent_trap", got)
	}
	if got := channelToGraphMITRE("mqtt"); got != "T1213" {
		t.Fatalf("channelToGraphMITRE(mqtt)=%q, want T1213", got)
	}
	if got := channelToGraphMITRE("agent_trap"); got != "T1592" {
		t.Fatalf("channelToGraphMITRE(agent_trap)=%q, want T1592", got)
	}

	// 2. MQTT positive attribution via route_kind, method, /mqtt prefix paths, and UA-only fallback (rk=="" && method=="").
	mqttCases := []struct {
		name string
		ev   engine.Event
	}{
		{"route_kind", engine.Event{Seq: 1, CampaignID: "c-mqtt", WorkerID: "w1", IP: "203.0.113.101", RouteKind: "mqtt_decoy"}},
		{"method", engine.Event{Seq: 1, CampaignID: "c-mqtt", WorkerID: "w1", IP: "203.0.113.102", Method: "MQTT"}},
		{"path_root", engine.Event{Seq: 1, CampaignID: "c-mqtt", WorkerID: "w1", IP: "203.0.113.103", Path: "/mqtt"}},
		{"path_connect", engine.Event{Seq: 1, CampaignID: "c-mqtt", WorkerID: "w1", IP: "203.0.113.104", Path: "/mqtt/connect"}},
		{"path_subscribe", engine.Event{Seq: 1, CampaignID: "c-mqtt", WorkerID: "w1", IP: "203.0.113.105", Path: "/mqtt/subscribe"}},
		{"path_publish_upper", engine.Event{Seq: 1, CampaignID: "c-mqtt", WorkerID: "w1", IP: "203.0.113.106", Path: "/MQTT/PUBLISH?qos=1"}},
		{"ua_only_no_rk_no_method", engine.Event{Seq: 1, CampaignID: "c-mqtt", WorkerID: "w1", IP: "203.0.113.107", UserAgent: "mqtt-client/paho-2.1"}},
	}
	for _, tc := range mqttCases {
		snap := engine.Snapshot{
			At: t0,
			Active: []engine.CampaignSummary{
				{ID: "c-mqtt", State: "active", Steps: 1, Workers: []engine.WorkerSummary{{ID: "w1", IP: tc.ev.IP, Requests: 1}}},
			},
			Events: []engine.Event{tc.ev},
		}
		g := BuildAttackGraphFromSnapshot(snap, AttackGraphOptions{})
		assertGraphInvariants(t, g, DefaultAttackGraphMaxNodes)
		ids := map[string]bool{}
		for _, n := range g.Nodes {
			ids[n.ID] = true
		}
		if !ids["protocol:mqtt"] || !ids["mitre:T1213"] || ids["mitre:T1530"] {
			t.Errorf("mqtt case %s: expected protocol:mqtt + mitre:T1213 without T1530, got %v", tc.name, ids)
		}
	}

	// 3. Spoofed mqtt-client/ UA MUST NOT hijack explicit protocols or plain HTTP, and MUST NEVER trigger false-positive T1213.
	spoofCases := []struct {
		name      string
		ev        engine.Event
		wantProto string
		wantMITRE string
	}{
		{
			name:      "spoof_search_with_rk",
			ev:        engine.Event{Seq: 1, CampaignID: "c-spoof", WorkerID: "w1", IP: "203.0.113.110", UserAgent: "mqtt-client/spoof", Method: "POST", Path: "/audit-2026/_search", RouteKind: "search_query"},
			wantProto: "protocol:search",
			wantMITRE: "mitre:T1530",
		},
		{
			name:      "spoof_vault_no_rk",
			ev:        engine.Event{Seq: 1, CampaignID: "c-spoof", WorkerID: "w1", IP: "203.0.113.111", UserAgent: "mqtt-client/spoof", Method: "GET", Path: "/v1/secret/data/prod/db"},
			wantProto: "protocol:vault",
			wantMITRE: "mitre:T1555.006",
		},
		{
			name:      "spoof_consul_no_rk",
			ev:        engine.Event{Seq: 1, CampaignID: "c-spoof", WorkerID: "w1", IP: "203.0.113.112", UserAgent: "mqtt-client/spoof", Method: "GET", Path: "/v1/kv/prod/app"},
			wantProto: "protocol:consul",
			wantMITRE: "mitre:T1555.006",
		},
		{
			name:      "spoof_etcd_no_rk",
			ev:        engine.Event{Seq: 1, CampaignID: "c-spoof", WorkerID: "w1", IP: "203.0.113.113", UserAgent: "mqtt-client/spoof", Method: "POST", Path: "/v3/kv/range"},
			wantProto: "protocol:etcd",
			wantMITRE: "mitre:T1555.006",
		},
		{
			name:      "spoof_agent_trap",
			ev:        engine.Event{Seq: 1, CampaignID: "c-spoof", WorkerID: "w1", IP: "203.0.113.114", UserAgent: "mqtt-client/spoof", Method: "GET", Path: "/.well-known/agent.json", RouteKind: "agent_trap_card"},
			wantProto: "protocol:agent_trap",
			wantMITRE: "mitre:T1592",
		},
		{
			name:      "spoof_http_recon",
			ev:        engine.Event{Seq: 1, CampaignID: "c-spoof", WorkerID: "w1", IP: "203.0.113.115", UserAgent: "mqtt-client/spoof", Method: "GET", Path: "/.env", RouteKind: "recon_env"},
			wantProto: "protocol:http",
			wantMITRE: "mitre:T1552.001",
		},
		{
			name:      "spoof_plain_get",
			ev:        engine.Event{Seq: 1, CampaignID: "c-spoof", WorkerID: "w1", IP: "203.0.113.116", UserAgent: "mqtt-client/spoof", Method: "GET", Path: "/healthz"},
			wantProto: "protocol:http",
		},
		{
			name:      "spoof_plain_post",
			ev:        engine.Event{Seq: 1, CampaignID: "c-spoof", WorkerID: "w1", IP: "203.0.113.117", UserAgent: "mqtt-client/spoof", Method: "POST", Path: "/api/v1/health"},
			wantProto: "protocol:http",
		},
		{
			name:      "non_mqtt_prefix_path",
			ev:        engine.Event{Seq: 1, CampaignID: "c-spoof", WorkerID: "w1", IP: "203.0.113.118", Method: "GET", Path: "/mqtt-status"},
			wantProto: "protocol:http",
		},
	}
	for _, tc := range spoofCases {
		snap := engine.Snapshot{
			At: t0,
			Active: []engine.CampaignSummary{
				{ID: "c-spoof", State: "active", Steps: 1, Workers: []engine.WorkerSummary{{ID: "w1", IP: tc.ev.IP, Requests: 1}}},
			},
			Events: []engine.Event{tc.ev},
		}
		g := BuildAttackGraphFromSnapshot(snap, AttackGraphOptions{})
		assertGraphInvariants(t, g, DefaultAttackGraphMaxNodes)
		ids := map[string]bool{}
		for _, n := range g.Nodes {
			ids[n.ID] = true
		}
		if !ids[tc.wantProto] || ids["protocol:mqtt"] || ids["mitre:T1213"] {
			t.Errorf("%s: spoofed mqtt-client/ UA hijacked protocol or falsely triggered T1213: got %v", tc.name, ids)
		}
		if tc.wantMITRE != "" && !ids[tc.wantMITRE] {
			t.Errorf("%s: missing expected MITRE %s, got %v", tc.name, tc.wantMITRE, ids)
		}
	}

	// 4. All 7 canonical AI Agent Trap paths & route_kind prefixes project protocol:agent_trap + T1592 + T1595
	//    and STRICTLY never falsely trigger T1213 / T1530 / T1555.006.
	agentTrapCases := []struct {
		name      string
		path      string
		routeKind string
	}{
		{"agent_json_rk", "/.well-known/agent.json", "agent_trap_card"},
		{"agent_card_json_rk", "/.well-known/agent-card.json", "agent_trap_card"},
		{"llms_txt_rk", "/llms.txt", "agent_trap_llms_index"},
		{"llms_full_txt_rk", "/llms-full.txt", "agent_trap_llms_full"},
		{"wellknown_ai_plugin_rk", "/.well-known/ai-plugin.json", "agent_trap_plugin"},
		{"root_ai_plugin_rk", "/ai-plugin.json", "agent_trap_plugin"},
		{"openapi_internal_rk", "/openapi-internal.json", "agent_trap_openapi"},
		{"agent_json_path_only", "/.well-known/agent.json", ""},
		{"agent_card_upper_query", "/.WELL-KNOWN/AGENT-CARD.JSON?v=1", ""},
		{"llms_txt_trailing_slash", "/llms.txt/", ""},
		{"llms_full_path_only", "/llms-full.txt", ""},
		{"wellknown_ai_plugin_path_only", "/.well-known/ai-plugin.json", ""},
		{"root_ai_plugin_path_only", "/ai-plugin.json", ""},
		{"openapi_internal_path_only", "/openapi-internal.json", ""},
	}
	for _, tc := range agentTrapCases {
		snap := engine.Snapshot{
			At: t0,
			Active: []engine.CampaignSummary{
				{ID: "c-agent", State: "active", Steps: 1, Workers: []engine.WorkerSummary{{ID: "w1", IP: "198.51.100.140", Requests: 1}}},
			},
			Events: []engine.Event{
				{Seq: 1, CampaignID: "c-agent", WorkerID: "w1", IP: "198.51.100.140", Method: "GET", Path: tc.path, RouteKind: tc.routeKind},
			},
		}
		g := BuildAttackGraphFromSnapshot(snap, AttackGraphOptions{})
		assertGraphInvariants(t, g, DefaultAttackGraphMaxNodes)
		ids := map[string]bool{}
		for _, n := range g.Nodes {
			ids[n.ID] = true
		}
		if !ids["protocol:agent_trap"] || !ids["mitre:T1592"] || !ids["mitre:T1595"] {
			t.Errorf("%s (%s): expected protocol:agent_trap + T1592 + T1595, got %v", tc.name, tc.path, ids)
		}
		for _, forbidden := range []string{"mitre:T1213", "mitre:T1530", "mitre:T1555.006"} {
			if ids[forbidden] {
				t.Errorf("%s (%s): falsely triggered %s (got %v)", tc.name, tc.path, forbidden, ids)
			}
		}
		var hasEdge1592, hasEdge1595 bool
		for _, e := range g.Edges {
			if e.Source == "protocol:agent_trap" && e.Target == "mitre:T1592" {
				hasEdge1592 = true
			}
			if e.Source == "protocol:agent_trap" && e.Target == "mitre:T1595" {
				hasEdge1595 = true
			}
		}
		if !hasEdge1592 || !hasEdge1595 {
			t.Errorf("%s (%s): expected edges protocol:agent_trap -> T1592 & T1595, got 1592=%v 1595=%v", tc.name, tc.path, hasEdge1592, hasEdge1595)
		}
	}

	// 5. Ring-wrap channel projection for mqtt (T1213 + T1078) and agent_trap (T1592 + T1078).
	wrapSnap := engine.Snapshot{
		At: t0,
		Active: []engine.CampaignSummary{
			{
				ID: "c-wrap-v64", State: "active", Steps: 4,
				Workers: []engine.WorkerSummary{
					{ID: "w1", IP: "198.51.100.141", Requests: 2},
					{ID: "w2", IP: "203.0.113.142", Requests: 2, CorrelatedVia: "ht-wrap-at"},
				},
				Tokens: []engine.TokenSummary{
					{TokenID: "ht-wrap-mqtt", Channel: "mqtt", OriginWorkerID: "w1", RedeemedCount: 1, LastRedeemer: "w2"},
					{TokenID: "ht-wrap-at", Channel: "agent_trap", OriginWorkerID: "w1", RedeemedCount: 1, LastRedeemer: "w2"},
				},
			},
		},
	}
	wrapG := BuildAttackGraphFromSnapshot(wrapSnap, AttackGraphOptions{})
	assertGraphInvariants(t, wrapG, DefaultAttackGraphMaxNodes)
	wrapIDs := map[string]bool{}
	for _, n := range wrapG.Nodes {
		wrapIDs[n.ID] = true
	}
	for _, want := range []string{"protocol:mqtt", "channel:mqtt", "protocol:agent_trap", "channel:agent_trap", "mitre:T1213", "mitre:T1592", "mitre:T1078"} {
		if !wrapIDs[want] {
			t.Errorf("ring-wrap v6.4 channel projection missing %s (got %v)", want, wrapIDs)
		}
	}

	// 6. Live HTTP E2E on GET /control/attack-graph combining Agent Trap (Ch36) -> MQTT (Ch35) cross-worker pivot.
	c, s, now := newTestConsole(t)
	auth := http.Header{"Authorization": {"Bearer " + testKey}}
	var atTok string
	outAT, err := s.Execute(engine.RequestMeta{IP: "198.51.100.151", UserAgent: "a2a-crawler/1.0", Method: "GET", Path: "/.well-known/agent.json"}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkAgentTrapProbe()
		tx.MarkReconLure("/.well-known/agent.json")
		atTok, _, _ = tx.MintLureToken(scene.ChannelAgentTrap, "a2a-agent-card", 0)
		return engine.ActionResult{Status: 200, RouteKind: "agent_trap_card", Body: []byte(`{"name":"mesh-agent"}`)}
	})
	if err != nil {
		t.Fatal(err)
	}
	*now = now.Add(300 * time.Millisecond)
	claims, fmtName, lag, ok := scene.VerifyAnyTokenWindow(s.EpochWindow(), atTok)
	if !ok {
		t.Fatal("failed to verify ChannelAgentTrap token")
	}
	mqttTok, _, mintedMQTT := s.MintDataDecoyToken(outAT.CampaignID, "203.0.113.152", scene.ChannelMQTT, 1)
	if !mintedMQTT {
		t.Fatal("failed to mint ChannelMQTT token")
	}
	if _, err := s.RecordMQTTProbe(engine.MQTTProbe{
		RemoteIP:       "203.0.113.152",
		ProtocolName:   "MQTT",
		ProtocolLevel:  4,
		ClientID:       "iot-sub-01",
		Username:       "svc-iot",
		AuthAttempted:  true,
		Subscriptions:  []string{"iot/mesh/telemetry/gateway-01"},
		Operations:     []string{"CONNECT", "SUBSCRIBE"},
		PacketsSeen:    2,
		RetainedPushed: 1,
		TokenIssued:    mqttTok,
		TokenRedeemed:  true,
		TokenFormat:    fmtName,
		TokenEpochLag:  lag,
		RedeemedClaims: claims,
		BytesWritten:   192,
	}); err != nil {
		t.Fatal(err)
	}

	rec := doGet(c, "GET", "/control/attack-graph?campaign="+outAT.CampaignID, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /control/attack-graph: code=%d", rec.Code)
	}
	var liveG AttackGraph
	if err := json.Unmarshal(rec.Body.Bytes(), &liveG); err != nil {
		t.Fatalf("unmarshal live graph: %v", err)
	}
	assertGraphInvariants(t, liveG, DefaultAttackGraphMaxNodes)
	liveIDs := map[string]bool{}
	for _, n := range liveG.Nodes {
		liveIDs[n.ID] = true
	}
	for _, want := range []string{
		"campaign:" + outAT.CampaignID,
		"protocol:agent_trap",
		"protocol:mqtt",
		"channel:agent_trap",
		"channel:mqtt",
		"mitre:T1592",
		"mitre:T1595",
		"mitre:T1213",
		"mitre:T1078",
		"verdict:L4",
	} {
		if !liveIDs[want] {
			t.Errorf("live /control/attack-graph missing %s (got %v)", want, liveIDs)
		}
	}
	if liveG.Meta.CrossWorkerEdges == 0 {
		t.Errorf("expected positive cross_worker_edges on Agent Trap -> MQTT pivot, got %+v", liveG.Meta)
	}
}

func TestTimelineMQTTAndAgentTrapEndToEnd(t *testing.T) {
	// 1. Unit checks for phase fallback, probe route detection, and channel inference.
	if p, tac := resolveTimelinePhase(nil, "mqtt", "mqtt_decoy", "", ""); p != "collection" || tac != "Collection" {
		t.Fatalf("resolveTimelinePhase(mqtt)=(%q, %q), want (collection, Collection)", p, tac)
	}
	if p, tac := resolveTimelinePhase(nil, "agent_trap", "agent_trap_card", "issued", ""); p != "reconnaissance" || tac != "Reconnaissance" {
		t.Fatalf("resolveTimelinePhase(agent_trap)=(%q, %q), want (reconnaissance, Reconnaissance)", p, tac)
	}
	if !isTimelineProbeRoute("mqtt_decoy") || !isTimelineProbeRoute("agent_trap_card") || !isTimelineProbeRoute("agent_trap_openapi") {
		t.Fatal("expected mqtt_decoy and agent_trap_* to be recognized by isTimelineProbeRoute")
	}
	if ch := inferTimelineChannel("mqtt_decoy", "/mqtt/subscribe", "mqtt"); ch != "mqtt" {
		t.Fatalf("inferTimelineChannel(mqtt)=%q, want mqtt", ch)
	}
	if ch := inferTimelineChannel("agent_trap_card", "/.well-known/agent.json", "agent_trap"); ch != "agent_trap" {
		t.Fatalf("inferTimelineChannel(agent_trap)=%q, want agent_trap", ch)
	}
	if ch := inferTimelineChannel("", "/llms-full.txt", "agent_trap"); ch != "agent_trap" {
		t.Fatalf("inferTimelineChannel(llms-full.txt)=%q, want agent_trap", ch)
	}

	// 2. Live HTTP E2E on GET /control/timeline: Agent Trap mint (Ch36) -> MQTT cross-worker/cross-protocol redeem (Ch35).
	c, s, now := newTestConsole(t)
	auth := http.Header{"Authorization": {"Bearer " + testKey}}

	var atTok string
	outAT, err := s.Execute(engine.RequestMeta{IP: "198.51.100.161", UserAgent: "agent-scout/2.0", Method: "GET", Path: "/llms.txt"}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkAgentTrapProbe()
		tx.MarkReconLure("/llms.txt")
		atTok, _, _ = tx.MintLureToken(scene.ChannelAgentTrap, "llms-txt", 0)
		return engine.ActionResult{Status: 200, RouteKind: "agent_trap_llms_index", Body: []byte("# Platform Index\n")}
	})
	if err != nil {
		t.Fatal(err)
	}
	*now = now.Add(450 * time.Millisecond)
	claims, fmtName, lag, ok := scene.VerifyAnyTokenWindow(s.EpochWindow(), atTok)
	if !ok {
		t.Fatal("failed to verify Agent Trap token")
	}
	mqttTok, _, mintedMQTT := s.MintDataDecoyToken(outAT.CampaignID, "203.0.113.162", scene.ChannelMQTT, 1)
	if !mintedMQTT {
		t.Fatal("failed to mint MQTT token")
	}
	if _, err := s.RecordMQTTProbe(engine.MQTTProbe{
		RemoteIP:        "203.0.113.162",
		ProtocolName:    "MQTT",
		ProtocolLevel:   4,
		ClientID:        "plc-harvester-01",
		Username:        "svc-ot",
		AuthAttempted:   true,
		Subscriptions:   []string{"ot/mesh/plc/substation-01/config"},
		PublishedTopics: []string{"ot/mesh/plc/substation-01/override"},
		Operations:      []string{"CONNECT", "SUBSCRIBE", "PUBLISH"},
		PacketsSeen:     3,
		RetainedPushed:  1,
		WriteAttempted:  true,
		TokenIssued:     mqttTok,
		TokenRedeemed:   true,
		TokenFormat:     fmtName,
		TokenEpochLag:   lag,
		RedeemedClaims:  claims,
		BytesWritten:    256,
	}); err != nil {
		t.Fatal(err)
	}

	rec := doGet(c, "GET", "/control/timeline?campaign="+outAT.CampaignID, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /control/timeline: code=%d", rec.Code)
	}
	var tl TimelineReport
	if err := json.Unmarshal(rec.Body.Bytes(), &tl); err != nil {
		t.Fatalf("unmarshal timeline: %v", err)
	}
	if tl.SchemaVersion != TimelineSchemaVersion || tl.Meta.EventCount != 2 || tl.Meta.TotalDurationMS != 450 {
		t.Fatalf("unexpected timeline meta: %+v", tl.Meta)
	}
	ev0, ev1 := tl.Events[0], tl.Events[1]
	if ev0.Protocol != "agent_trap" || ev0.Phase != "reconnaissance" || ev0.Tactic != "Reconnaissance" || ev0.TokenChannel != "agent_trap" {
		t.Fatalf("unexpected agent_trap timeline event: %+v", ev0)
	}
	if len(ev0.MITREIDs) != 2 || ev0.MITREIDs[0] != "T1592" || ev0.MITREIDs[1] != "T1595" {
		t.Fatalf("agent_trap MITREIDs=%v, want [T1592 T1595]", ev0.MITREIDs)
	}
	if ev1.Protocol != "mqtt" || ev1.Phase != "collection" || ev1.Tactic != "Collection" || !ev1.CrossWorker || !ev1.CrossProtocol {
		t.Fatalf("unexpected mqtt timeline event: %+v", ev1)
	}
	if !strings.Contains(strings.Join(ev1.MITREIDs, ","), "T1213") || !strings.Contains(strings.Join(ev1.MITREIDs, ","), "T1078") || strings.Contains(strings.Join(ev1.MITREIDs, ","), "T1530") {
		t.Fatalf("mqtt MITREIDs=%v, want T1213 + T1078 without T1530", ev1.MITREIDs)
	}
	if len(tl.PhaseSummary) != 2 || tl.PhaseSummary[0].Phase != "reconnaissance" || tl.PhaseSummary[1].Phase != "collection" {
		t.Fatalf("expected canonical phase_summary [reconnaissance, collection], got %+v", tl.PhaseSummary)
	}
	var sawCrossLineage bool
	for _, lin := range tl.TokenLineages {
		if lin.Channel == "agent_trap" && lin.MintedProtocol == "agent_trap" && lin.RedeemedProtocol == "mqtt" && lin.CrossWorker && lin.CrossProtocol && lin.RelayMS == 450 {
			sawCrossLineage = true
		}
	}
	if !sawCrossLineage {
		t.Fatalf("expected agent_trap -> mqtt cross-worker/cross-protocol lineage, got %+v", tl.TokenLineages)
	}
}

func unpackAndVerifyConsoleEvidenceTarGz(t *testing.T, raw []byte, signingKey []byte, wantCampaign string) (EvidenceManifest, map[string][]byte) {
	t.Helper()
	gr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("gzip.NewReader failed: %v", err)
	}
	defer gr.Close()

	// Verify deterministic gzip wire header fields (RFC 1952 MTIME=0 -> IsZero() in gzip.Reader, OS=255).
	if len(raw) < 10 || raw[4] != 0 || raw[5] != 0 || raw[6] != 0 || raw[7] != 0 || raw[9] != 255 {
		t.Fatalf("non-deterministic raw gzip header bytes: %x", raw[:min(len(raw), 10)])
	}
	if gr.Header.Name != "" || gr.Header.Comment != "" || (!gr.Header.ModTime.IsZero() && !gr.Header.ModTime.Equal(time.Unix(0, 0).UTC())) || gr.Header.OS != 255 {
		t.Fatalf("non-deterministic gzip header: name=%q comment=%q modtime=%v os=%d", gr.Header.Name, gr.Header.Comment, gr.Header.ModTime, gr.Header.OS)
	}

	tr := tar.NewReader(gr)
	files := make(map[string][]byte, 9)
	var names []string
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar.Next failed: %v", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			t.Fatalf("tar entry %q has non-regular typeflag=%v", hdr.Name, hdr.Typeflag)
		}
		if hdr.Mode != 0644 || hdr.Uid != 0 || hdr.Gid != 0 || hdr.Uname != "" || hdr.Gname != "" || !hdr.ModTime.Equal(time.Unix(0, 0).UTC()) {
			t.Fatalf("non-deterministic tar header for %q: mode=%o uid=%d gid=%d uname=%q gname=%q modtime=%v",
				hdr.Name, hdr.Mode, hdr.Uid, hdr.Gid, hdr.Uname, hdr.Gname, hdr.ModTime)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("read tar entry %q: %v", hdr.Name, err)
		}
		if bytes.Contains(data, []byte(testKey)) {
			t.Fatalf("evidence archive entry %q leaked console bearer key", hdr.Name)
		}
		if len(signingKey) > 0 && bytes.Contains(data, signingKey) {
			t.Fatalf("evidence archive entry %q leaked raw HMAC signing key", hdr.Name)
		}
		if _, dup := files[hdr.Name]; dup {
			t.Fatalf("duplicate tar entry %q", hdr.Name)
		}
		names = append(names, hdr.Name)
		files[hdr.Name] = data
	}

	// Verify exact ASCII ascending order and presence/absence of SIGNATURE.hmac.
	wantSigned := len(signingKey) > 0
	var wantNames []string
	if wantSigned {
		wantNames = []string{
			"MANIFEST.json",
			"SIGNATURE.hmac",
			"attack-graph.json",
			"iocs.csv",
			"iocs.json",
			"sigma-rules.yml",
			"snapshot.json",
			"stix21.json",
			"timeline.json",
		}
	} else {
		wantNames = []string{
			"MANIFEST.json",
			"attack-graph.json",
			"iocs.csv",
			"iocs.json",
			"sigma-rules.yml",
			"snapshot.json",
			"stix21.json",
			"timeline.json",
		}
	}
	if len(names) != len(wantNames) {
		t.Fatalf("tar entry count=%d (%v), want %d (%v)", len(names), names, len(wantNames), wantNames)
	}
	for i := range wantNames {
		if names[i] != wantNames[i] {
			t.Fatalf("tar entry[%d]=%q, want %q (all=%v)", i, names[i], wantNames[i], names)
		}
	}

	manifestRaw := files["MANIFEST.json"]
	if !bytes.HasSuffix(manifestRaw, []byte("\n")) {
		t.Fatal("MANIFEST.json must end with trailing LF")
	}
	if !bytes.Contains(manifestRaw, []byte("\n  \"schema_version\": \"ouroboros-evidence-v1\",")) {
		t.Fatalf("MANIFEST.json must be 2-space indented:\n%s", string(manifestRaw))
	}

	// Verify exact 12 top-level JSON fields.
	var rawFields map[string]json.RawMessage
	if err := json.Unmarshal(manifestRaw, &rawFields); err != nil {
		t.Fatalf("unmarshal MANIFEST.json keys: %v", err)
	}
	if len(rawFields) != 12 {
		t.Fatalf("MANIFEST.json top-level field count=%d, want 12 (fields=%v)", len(rawFields), rawFields)
	}

	var manifest EvidenceManifest
	dec := json.NewDecoder(bytes.NewReader(manifestRaw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&manifest); err != nil {
		t.Fatalf("strict decode MANIFEST.json: %v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		t.Fatalf("MANIFEST.json has trailing JSON token: %v", err)
	}

	if manifest.SchemaVersion != EvidenceSchemaVersion || manifest.Version != EvidenceProductVersion ||
		manifest.Source != EvidenceSourceLive || manifest.CampaignFilter != wantCampaign ||
		manifest.FileCount != 7 || len(manifest.Files) != 7 || manifest.Signed != wantSigned {
		t.Fatalf("unexpected MANIFEST.json fields: %+v", manifest)
	}
	if _, err := time.Parse(time.RFC3339, manifest.GeneratedAt); err != nil {
		t.Fatalf("invalid generated_at %q: %v", manifest.GeneratedAt, err)
	}

	var sumBytes int64
	for i, f := range manifest.Files {
		if i > 0 && manifest.Files[i-1].Path >= f.Path {
			t.Fatalf("MANIFEST.files not strictly sorted: %q >= %q", manifest.Files[i-1].Path, f.Path)
		}
		payload, ok := files[f.Path]
		if !ok {
			t.Fatalf("MANIFEST.files references missing tar payload %q", f.Path)
		}
		if f.Size != int64(len(payload)) {
			t.Fatalf("size mismatch for %q: manifest=%d actual=%d", f.Path, f.Size, len(payload))
		}
		digest := sha256.Sum256(payload)
		if f.SHA256 != hex.EncodeToString(digest[:]) {
			t.Fatalf("sha256 mismatch for %q: manifest=%s actual=%x", f.Path, f.SHA256, digest)
		}
		sumBytes += f.Size
	}
	if manifest.TotalBytes != sumBytes {
		t.Fatalf("total_bytes=%d, want %d", manifest.TotalBytes, sumBytes)
	}

	// Recompute bundle_id using the frozen domain-separated formula.
	wantBundleID := computeEvidenceBundleID(EvidenceSourceLive, wantCampaign, manifest.Files)
	if manifest.BundleID != wantBundleID || !strings.HasPrefix(manifest.BundleID, "evid-") || len(manifest.BundleID) != 21 {
		t.Fatalf("bundle_id=%q, want %q", manifest.BundleID, wantBundleID)
	}

	if !wantSigned {
		if manifest.SignatureAlg != "" || manifest.KeyID != "" {
			t.Fatalf("unsigned manifest must have empty signature_alg and key_id, got alg=%q key_id=%q", manifest.SignatureAlg, manifest.KeyID)
		}
	} else {
		wantKeySum := sha256.Sum256(signingKey)
		wantKeyID := hex.EncodeToString(wantKeySum[:8])
		if manifest.SignatureAlg != EvidenceSignatureAlg || manifest.KeyID != wantKeyID {
			t.Fatalf("signed manifest metadata mismatch: alg=%q key_id=%q wantKeyID=%q", manifest.SignatureAlg, manifest.KeyID, wantKeyID)
		}
		sigRaw := files["SIGNATURE.hmac"]
		if len(sigRaw) == 0 || len(sigRaw) > 512 || !bytes.HasSuffix(sigRaw, []byte("\n")) {
			t.Fatalf("invalid SIGNATURE.hmac size/ending: len=%d", len(sigRaw))
		}
		lines := strings.Split(strings.TrimSuffix(string(sigRaw), "\n"), "\n")
		if len(lines) != 5 {
			t.Fatalf("SIGNATURE.hmac line count=%d, want 5: %q", len(lines), string(sigRaw))
		}
		mDigest := sha256.Sum256(manifestRaw)
		mac := hmac.New(sha256.New, signingKey)
		_, _ = mac.Write([]byte("ouroboros-evidence-v1\n"))
		_, _ = mac.Write(manifestRaw)
		wantSigLines := []string{
			"schema_version=ouroboros-evidence-v1",
			"signature_alg=HMAC-SHA256",
			"key_id=" + wantKeyID,
			"manifest_sha256=" + hex.EncodeToString(mDigest[:]),
			"signature_hex=" + hex.EncodeToString(mac.Sum(nil)),
		}
		for i := range wantSigLines {
			if lines[i] != wantSigLines[i] {
				t.Fatalf("SIGNATURE.hmac line[%d]=%q, want %q", i, lines[i], wantSigLines[i])
			}
		}
	}

	return manifest, files
}

func TestIncidentEvidenceBundleEndpointPipelineAndIntegrity(t *testing.T) {
	c, s, now := newTestConsole(t)
	auth := http.Header{"Authorization": {"Bearer " + testKey}}

	// 0. Nil receiver & key validation checks.
	var nilConsole *Console
	if err := nilConsole.SetEvidenceSigningKey(nil); err != nil {
		t.Fatalf("nil console SetEvidenceSigningKey(nil): %v", err)
	}
	if err := nilConsole.SetEvidenceSigningKey(bytes.Repeat([]byte("k"), 32)); err == nil {
		t.Fatal("nil console SetEvidenceSigningKey(valid) should return error")
	}
	nilConsole.ClearEvidenceSigningKey()
	nilConsole.SetEvidenceRateLimit(10, time.Second)

	if err := c.SetEvidenceSigningKey(bytes.Repeat([]byte("a"), 31)); err != ErrEvidenceKeyInvalid {
		t.Fatalf("31-byte key: err=%v, want ErrEvidenceKeyInvalid", err)
	}
	if err := c.SetEvidenceSigningKey(bytes.Repeat([]byte("a"), 129)); err != ErrEvidenceKeyInvalid {
		t.Fatalf("129-byte key: err=%v, want ErrEvidenceKeyInvalid", err)
	}
	if err := c.SetEvidenceSigningKey(bytes.Repeat([]byte("b"), 128)); err != nil {
		t.Fatalf("128-byte key rejected: %v", err)
	}
	if err := c.SetEvidenceSigningKey([]byte{}); err != nil {
		t.Fatalf("empty key clear failed: %v", err)
	}

	// Seed two distinct campaigns for full & campaign-filtered bundle verification.
	var tokA string
	outA, err := s.Execute(engine.RequestMeta{IP: "198.51.100.11", UserAgent: "evidence-a/1.0", Method: "GET", Path: "/.env"}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/.env")
		tokA, _, _ = tx.MintLureToken(scene.ChannelEnv, "bootstrap", 0)
		return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("env-a")}
	})
	if err != nil {
		t.Fatal(err)
	}
	*now = now.Add(250 * time.Millisecond)
	_, err = s.Execute(engine.RequestMeta{IP: "203.0.113.22", UserAgent: "evidence-a2/1.0", Method: "POST", Path: "/api/v1/auth/exchange", PresentedToken: tokA}, func(tx *engine.Tx) engine.ActionResult {
		tx.AdvanceDepth("auth_exchange", "svc-a")
		return engine.ActionResult{Status: 200, RouteKind: "auth_exchange", Body: []byte("exchanged")}
	})
	if err != nil {
		t.Fatal(err)
	}
	*now = now.Add(250 * time.Millisecond)
	outB, err := s.Execute(engine.RequestMeta{IP: "192.0.2.99", UserAgent: "evidence-b/1.0", Method: "GET", Path: "/.git/HEAD"}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/.git/HEAD")
		tx.MintLureToken(scene.ChannelGit, "git-ref", 0)
		return engine.ActionResult{Status: 200, RouteKind: "labyrinth_git", Body: []byte("ref: refs/heads/main\n")}
	})
	if err != nil {
		t.Fatal(err)
	}

	// Stage 1: Method gate (only GET and HEAD allowed; others -> 405 + Allow: GET, HEAD).
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		rec := doGet(c, m, "/control/incident-bundle.tar.gz", auth)
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
			t.Errorf("%s /control/incident-bundle.tar.gz: code=%d Allow=%q, want 405 / GET, HEAD", m, rec.Code, rec.Header().Get("Allow"))
		}
		if rec.Header().Get("X-Ouroboros-Evidence-SHA256") != "" || rec.Header().Get("Content-Disposition") != "" {
			t.Errorf("%s leaked evidence headers on 405", m)
		}
	}
	// Regression: HEAD on existing GET-only endpoints MUST still return 405 + Allow: GET.
	for _, p := range []string{"/control/cluster", "/control/metrics", "/control/timeline", "/control/attack-graph", "/control/snapshot"} {
		rec := doGet(c, http.MethodHead, p, auth)
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodGet {
			t.Fatalf("HEAD %s regression: code=%d Allow=%q, want 405 / GET", p, rec.Code, rec.Header().Get("Allow"))
		}
	}

	// Stage 2: Request hygiene checks (ForceQuery, RawPath, IsAbs, non-zero ContentLength, TransferEncoding -> 400).
	for _, name := range []string{"force_query", "raw_path", "is_abs", "body", "chunked"} {
		var req *http.Request
		switch name {
		case "force_query":
			req = httptest.NewRequest(http.MethodGet, "/control/incident-bundle.tar.gz?", nil)
		case "raw_path":
			req = httptest.NewRequest(http.MethodGet, "/control/incident-bundle.tar.gz", nil)
			req.URL.RawPath = "/control/incident-bundle.tar.gz%20"
		case "is_abs":
			req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:12345/control/incident-bundle.tar.gz", nil)
		case "body":
			req = httptest.NewRequest(http.MethodGet, "/control/incident-bundle.tar.gz", strings.NewReader("bad-body"))
		case "chunked":
			req = httptest.NewRequest(http.MethodGet, "/control/incident-bundle.tar.gz", nil)
			req.TransferEncoding = []string{"chunked"}
		}
		req.Host = consoleHost
		req.Header = auth.Clone()
		rec := httptest.NewRecorder()
		c.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("hygiene case %s: code=%d, want 400", name, rec.Code)
		}
		if rec.Header().Get("X-Ouroboros-Evidence-SHA256") != "" {
			t.Errorf("hygiene case %s leaked evidence headers", name)
		}
	}

	// Stage 3: Pre-Auth 401/403 strictly precedes rate limit, query parsing, and packaging with zero header leakage.
	for _, tc := range []struct {
		method, path string
		hdr          http.Header
		want         int
	}{
		{http.MethodGet, "/control/incident-bundle.tar.gz", nil, http.StatusUnauthorized},
		{http.MethodHead, "/control/incident-bundle.tar.gz", nil, http.StatusUnauthorized},
		{http.MethodGet, "/control/incident-bundle.tar.gz?bad=1", nil, http.StatusUnauthorized},
		{http.MethodGet, "/control/incident-bundle.tar.gz", http.Header{"Authorization": {testKey}}, http.StatusUnauthorized},
		{http.MethodGet, "/control/incident-bundle.tar.gz", http.Header{"Authorization": {"Bearer " + testKey, "Bearer " + testKey}}, http.StatusUnauthorized},
		{http.MethodGet, "/control/incident-bundle.tar.gz", http.Header{"Authorization": {"Bearer " + testKey}, "Origin": {"http://evil.invalid"}}, http.StatusForbidden},
		{http.MethodGet, "/control/incident-bundle.tar.gz", http.Header{"Authorization": {"Bearer " + testKey}, "Sec-Fetch-Site": {"cross-site"}}, http.StatusForbidden},
	} {
		rec := doGet(c, tc.method, tc.path, tc.hdr)
		if rec.Code != tc.want {
			t.Errorf("pre-auth %s %s: code=%d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
		if tc.want == http.StatusUnauthorized && rec.Header().Get("WWW-Authenticate") != `Bearer realm="Ouroboros"` {
			t.Errorf("pre-auth %s %s missing WWW-Authenticate", tc.method, tc.path)
		}
		for _, leaked := range []string{"X-Ouroboros-Evidence-SHA256", "X-Ouroboros-Evidence-Signed", "X-Ouroboros-Evidence-Bundle-ID", "Content-Disposition", "Retry-After"} {
			if rec.Header().Get(leaked) != "" {
				t.Errorf("pre-auth %s %s leaked header %s=%q", tc.method, tc.path, leaked, rec.Header().Get(leaked))
			}
		}
	}

	// Stage 5: Invalid query parameters (after auth -> 400).
	for _, badQuery := range []string{
		"foo=bar",
		"campaign=",
		"campaign=a&campaign=b",
		"campaign=a&extra=1",
		"campaign=../etc/passwd",
		"campaign=a%20b",
		"campaign=a;b",
		"campaign=a=b",
		"campaign=" + strings.Repeat("a", 129),
		strings.Repeat("x", 260),
	} {
		rec := doGet(c, http.MethodGet, "/control/incident-bundle.tar.gz?"+badQuery, auth)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("bad query %q: code=%d, want 400", badQuery, rec.Code)
		}
	}

	// Reset limiter cleanly to default (30 req / 10s when clamped from <= 0).
	c.SetEvidenceRateLimit(0, 0)

	// Stage 6A: Unsigned HEAD + GET (HEAD does not write body or increment counter; GET does both).
	recHead := doGet(c, http.MethodHead, "/control/incident-bundle.tar.gz", auth)
	if recHead.Code != http.StatusOK {
		t.Fatalf("HEAD unsigned: code=%d", recHead.Code)
	}
	if recHead.Body.Len() != 0 {
		t.Fatalf("HEAD must not write response body, got %d bytes", recHead.Body.Len())
	}
	if ct := recHead.Header().Get("Content-Type"); ct != "application/gzip" {
		t.Fatalf("HEAD Content-Type=%q, want application/gzip", ct)
	}
	if cc := recHead.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("HEAD Cache-Control=%q, want no-store", cc)
	}
	if sigHdr := recHead.Header().Get("X-Ouroboros-Evidence-Signed"); sigHdr != "false" {
		t.Fatalf("HEAD X-Ouroboros-Evidence-Signed=%q, want false", sigHdr)
	}
	headBundleID := recHead.Header().Get("X-Ouroboros-Evidence-Bundle-ID")
	headSHA := recHead.Header().Get("X-Ouroboros-Evidence-SHA256")
	headCL := recHead.Header().Get("Content-Length")
	if !strings.HasPrefix(headBundleID, "evid-") || len(headSHA) != 64 || headCL == "" || headCL == "0" {
		t.Fatalf("invalid HEAD evidence headers: id=%q sha=%q cl=%q", headBundleID, headSHA, headCL)
	}
	wantDisp := fmt.Sprintf(`attachment; filename="ouroboros-evidence-%s.tar.gz"`, headBundleID)
	if recHead.Header().Get("Content-Disposition") != wantDisp {
		t.Fatalf("HEAD Content-Disposition=%q, want %q", recHead.Header().Get("Content-Disposition"), wantDisp)
	}
	// Verify HEAD did NOT increment ouroboros_evidence_bundles_exported_total.
	if mBody := doGet(c, http.MethodGet, "/control/metrics", auth).Body.String(); !strings.Contains(mBody, "ouroboros_evidence_bundles_exported_total 0\n") {
		t.Fatalf("HEAD must not increment evidenceBundlesExported:\n%s", mBody)
	}

	recGet := doGet(c, http.MethodGet, "/control/incident-bundle.tar.gz", auth)
	if recGet.Code != http.StatusOK {
		t.Fatalf("GET unsigned: code=%d", recGet.Code)
	}
	getBytes := recGet.Body.Bytes()
	getDigest := sha256.Sum256(getBytes)
	getSHA := hex.EncodeToString(getDigest[:])
	if getSHA != recGet.Header().Get("X-Ouroboros-Evidence-SHA256") || getSHA != headSHA {
		t.Fatalf("SHA-256 mismatch: actual=%s header=%s head=%s", getSHA, recGet.Header().Get("X-Ouroboros-Evidence-SHA256"), headSHA)
	}
	if recGet.Header().Get("X-Ouroboros-Evidence-Bundle-ID") != headBundleID {
		t.Fatalf("Bundle-ID mismatch between GET and HEAD: %q vs %q", recGet.Header().Get("X-Ouroboros-Evidence-Bundle-ID"), headBundleID)
	}
	if recGet.Header().Get("Content-Length") != fmt.Sprintf("%d", len(getBytes)) || recGet.Header().Get("Content-Length") != headCL {
		t.Fatalf("Content-Length mismatch: hdr=%q actual=%d head=%q", recGet.Header().Get("Content-Length"), len(getBytes), headCL)
	}
	if mBody := doGet(c, http.MethodGet, "/control/metrics", auth).Body.String(); !strings.Contains(mBody, "ouroboros_evidence_bundles_exported_total 1\n") {
		t.Fatalf("GET must increment evidenceBundlesExported to 1:\n%s", mBody)
	}
	uManifest, uFiles := unpackAndVerifyConsoleEvidenceTarGz(t, getBytes, nil, "")
	if uManifest.BundleID != headBundleID {
		t.Fatalf("manifest bundle_id=%q != header %q", uManifest.BundleID, headBundleID)
	}
	if !bytes.Contains(uFiles["snapshot.json"], []byte(outA.CampaignID)) || !bytes.Contains(uFiles["snapshot.json"], []byte(outB.CampaignID)) {
		t.Fatal("unfiltered snapshot.json should contain both campaigns")
	}

	// Stage 6B: Signed bundle export + deep-copy key isolation.
	rawKey := []byte("0123456789abcdef0123456789abcdef-v7-evidence")
	keyCopy := append([]byte(nil), rawKey...)
	if err := c.SetEvidenceSigningKey(rawKey); err != nil {
		t.Fatalf("SetEvidenceSigningKey: %v", err)
	}
	// Mutate caller slice after registration to prove internal deep copy.
	for i := range rawKey {
		rawKey[i] = 'X'
	}

	recSigned := doGet(c, http.MethodGet, "/control/incident-bundle.tar.gz", auth)
	if recSigned.Code != http.StatusOK || recSigned.Header().Get("X-Ouroboros-Evidence-Signed") != "true" {
		t.Fatalf("GET signed: code=%d signed=%q", recSigned.Code, recSigned.Header().Get("X-Ouroboros-Evidence-Signed"))
	}
	sDigest := sha256.Sum256(recSigned.Body.Bytes())
	if hex.EncodeToString(sDigest[:]) != recSigned.Header().Get("X-Ouroboros-Evidence-SHA256") {
		t.Fatal("signed archive SHA-256 header mismatch")
	}
	sManifest, _ := unpackAndVerifyConsoleEvidenceTarGz(t, recSigned.Body.Bytes(), keyCopy, "")
	if sManifest.BundleID != recSigned.Header().Get("X-Ouroboros-Evidence-Bundle-ID") {
		t.Fatalf("signed manifest bundle_id=%q != header %q", sManifest.BundleID, recSigned.Header().Get("X-Ouroboros-Evidence-Bundle-ID"))
	}
	if mBody := doGet(c, http.MethodGet, "/control/metrics", auth).Body.String(); !strings.Contains(mBody, "ouroboros_evidence_bundles_exported_total 2\n") {
		t.Fatalf("second GET must increment evidenceBundlesExported to 2:\n%s", mBody)
	}

	// Stage 6C: Campaign-filtered signed bundle (?campaign=outA.CampaignID).
	recCamp := doGet(c, http.MethodGet, "/control/incident-bundle.tar.gz?campaign="+outA.CampaignID, auth)
	if recCamp.Code != http.StatusOK || recCamp.Header().Get("X-Ouroboros-Evidence-Signed") != "true" {
		t.Fatalf("GET campaign-filtered: code=%d", recCamp.Code)
	}
	campManifest, campFiles := unpackAndVerifyConsoleEvidenceTarGz(t, recCamp.Body.Bytes(), keyCopy, outA.CampaignID)
	if campManifest.BundleID == sManifest.BundleID {
		t.Fatalf("campaign-filtered bundle_id %q must differ from unfiltered %q", campManifest.BundleID, sManifest.BundleID)
	}
	if !bytes.Contains(campFiles["snapshot.json"], []byte(outA.CampaignID)) || bytes.Contains(campFiles["snapshot.json"], []byte(outB.CampaignID)) {
		t.Fatal("campaign-filtered snapshot.json leaked other campaign or omitted target campaign")
	}
	if bytes.Contains(campFiles["attack-graph.json"], []byte(outB.CampaignID)) || bytes.Contains(campFiles["timeline.json"], []byte(outB.CampaignID)) {
		t.Fatal("campaign-filtered attack-graph.json or timeline.json leaked other campaign")
	}

	// ClearEvidenceSigningKey switches back to unsigned.
	c.ClearEvidenceSigningKey()
	recUnsignedAgain := doGet(c, http.MethodGet, "/control/incident-bundle.tar.gz", auth)
	if recUnsignedAgain.Code != http.StatusOK || recUnsignedAgain.Header().Get("X-Ouroboros-Evidence-Signed") != "false" {
		t.Fatalf("post-clear GET: code=%d signed=%q", recUnsignedAgain.Code, recUnsignedAgain.Header().Get("X-Ouroboros-Evidence-Signed"))
	}
	unpackAndVerifyConsoleEvidenceTarGz(t, recUnsignedAgain.Body.Bytes(), nil, "")

	// Stage 4: Dedicated rate limit (429 + Retry-After: 1 + JSON body on GET, empty body on HEAD; Pre-Auth still returns 401 when saturated).
	c.SetEvidenceRateLimit(2, time.Minute)
	if rec := doGet(c, http.MethodHead, "/control/incident-bundle.tar.gz", auth); rec.Code != http.StatusOK {
		t.Fatalf("rate-limit req 1: code=%d", rec.Code)
	}
	if rec := doGet(c, http.MethodGet, "/control/incident-bundle.tar.gz", auth); rec.Code != http.StatusOK {
		t.Fatalf("rate-limit req 2: code=%d", rec.Code)
	}
	rec429 := doGet(c, http.MethodGet, "/control/incident-bundle.tar.gz", auth)
	if rec429.Code != http.StatusTooManyRequests || rec429.Header().Get("Retry-After") != "1" ||
		rec429.Body.String() != "{\"error\":\"rate_limit_exceeded\"}\n" {
		t.Fatalf("expected 429 rate_limit_exceeded: code=%d retry=%q body=%q", rec429.Code, rec429.Header().Get("Retry-After"), rec429.Body.String())
	}
	recHead429 := doGet(c, http.MethodHead, "/control/incident-bundle.tar.gz", auth)
	if recHead429.Code != http.StatusTooManyRequests || recHead429.Header().Get("Retry-After") != "1" || recHead429.Body.Len() != 0 {
		t.Fatalf("expected HEAD 429 empty body: code=%d retry=%q len=%d", recHead429.Code, recHead429.Header().Get("Retry-After"), recHead429.Body.Len())
	}
	// Unauthenticated request while limiter is saturated MUST still return 401 (never 429).
	recUnauthSat := doGet(c, http.MethodGet, "/control/incident-bundle.tar.gz", nil)
	if recUnauthSat.Code != http.StatusUnauthorized || recUnauthSat.Header().Get("Retry-After") != "" {
		t.Fatalf("pre-auth violated while rate-limited: code=%d retry=%q", recUnauthSat.Code, recUnauthSat.Header().Get("Retry-After"))
	}

	// Concurrent -race stress: rotating signing keys while serving GET/HEAD bundles and scraping /control/metrics.
	c.SetEvidenceRateLimit(10000, time.Minute)
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		k := bytes.Repeat([]byte("r"), 32)
		for i := 0; i < 30; i++ {
			if i%2 == 0 {
				_ = c.SetEvidenceSigningKey(k)
			} else {
				c.ClearEvidenceSigningKey()
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			m := http.MethodGet
			if i%2 == 1 {
				m = http.MethodHead
			}
			rec := doGet(c, m, "/control/incident-bundle.tar.gz", auth)
			if rec.Code != http.StatusOK {
				t.Errorf("concurrent %s[%d]: code=%d", m, i, rec.Code)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			rec := doGet(c, http.MethodGet, "/control/metrics", auth)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ouroboros_evidence_bundles_exported_total ") {
				t.Errorf("concurrent metrics[%d]: code=%d", i, rec.Code)
			}
		}
	}()
	wg.Wait()
}

func TestSIEMStatsProviderMetricsAndClusterETag(t *testing.T) {
	c, _, _ := newTestConsole(t)
	auth := http.Header{"Authorization": {"Bearer " + testKey}}

	// Nil receiver safety.
	var nilConsole *Console
	nilConsole.SetSIEMStatsProvider(func() SIEMStats { return SIEMStats{Enabled: true} })

	// Track provider calls to guarantee unauthorized requests NEVER invoke SIEMStatsProvider.
	var calls atomic.Int64
	var delivered atomic.Uint64
	var dropped atomic.Uint64
	delivered.Store(42)
	dropped.Store(3)

	c.SetSIEMStatsProvider(func() SIEMStats {
		calls.Add(1)
		return SIEMStats{
			Enabled:        true,
			Format:         "ecs",
			TargetRedacted: "https://siem.example.invalid/ingest",
			QueueDepth:     4,
			QueueCapacity:  1024,
			Delivered:      delivered.Load(),
			Dropped:        dropped.Load(),
			Errors:         1,
		}
	})

	// Unauthorized requests MUST NOT invoke SIEMStatsProvider.
	for _, p := range []string{"/control/metrics", "/control/cluster"} {
		if rec := doGet(c, http.MethodGet, p, nil); rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauth GET %s: code=%d", p, rec.Code)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("SIEMStatsProvider invoked on unauthorized requests: calls=%d", calls.Load())
	}

	// Authorized /control/metrics exposes delivered/dropped counters without leaking target URL.
	m1 := doGet(c, http.MethodGet, "/control/metrics", auth)
	if m1.Code != http.StatusOK {
		t.Fatalf("GET /control/metrics: code=%d", m1.Code)
	}
	mBody := m1.Body.String()
	if !strings.Contains(mBody, "ouroboros_siem_events_delivered_total 42\n") ||
		!strings.Contains(mBody, "ouroboros_siem_events_dropped_total 3\n") {
		t.Fatalf("SIEM metrics mismatch:\n%s", mBody)
	}
	if strings.Contains(mBody, "siem.example.invalid") {
		t.Fatal("/control/metrics must never leak SIEM target URL")
	}

	// Authorized /control/cluster embeds SIEMStats and folds it into weak ETag / 304.
	cl1 := doGet(c, http.MethodGet, "/control/cluster", auth)
	if cl1.Code != http.StatusOK {
		t.Fatalf("GET /control/cluster: code=%d", cl1.Code)
	}
	tag1 := cl1.Header().Get("ETag")
	var st1 ClusterState
	if err := json.Unmarshal(cl1.Body.Bytes(), &st1); err != nil {
		t.Fatalf("unmarshal ClusterState: %v", err)
	}
	if !st1.SIEM.Enabled || st1.SIEM.Format != "ecs" || st1.SIEM.TargetRedacted != "https://siem.example.invalid/ingest" ||
		st1.SIEM.QueueDepth != 4 || st1.SIEM.QueueCapacity != 1024 || st1.SIEM.Delivered != 42 || st1.SIEM.Dropped != 3 || st1.SIEM.Errors != 1 {
		t.Fatalf("unexpected ClusterState.SIEM: %+v", st1.SIEM)
	}

	h304 := auth.Clone()
	h304.Set("If-None-Match", tag1)
	if cl304 := doGet(c, http.MethodGet, "/control/cluster", h304); cl304.Code != http.StatusNotModified {
		t.Fatalf("unchanged SIEM state expected 304, got %d", cl304.Code)
	}

	// Mutating SIEMStats rotates /control/cluster ETag -> 200.
	delivered.Store(99)
	cl2 := doGet(c, http.MethodGet, "/control/cluster", h304)
	if cl2.Code != http.StatusOK || cl2.Header().Get("ETag") == tag1 {
		t.Fatalf("mutated SIEM stats must rotate cluster ETag: code=%d old=%q new=%q", cl2.Code, tag1, cl2.Header().Get("ETag"))
	}
	var st2 ClusterState
	if err := json.Unmarshal(cl2.Body.Bytes(), &st2); err != nil {
		t.Fatalf("unmarshal updated ClusterState: %v", err)
	}
	if st2.SIEM.Delivered != 99 {
		t.Fatalf("expected updated SIEM delivered=99, got %+v", st2.SIEM)
	}

	// Resetting provider to nil returns disabled zero defaults.
	c.SetSIEMStatsProvider(nil)
	cl3 := doGet(c, http.MethodGet, "/control/cluster", auth)
	var st3 ClusterState
	if err := json.Unmarshal(cl3.Body.Bytes(), &st3); err != nil {
		t.Fatalf("unmarshal reset ClusterState: %v", err)
	}
	if st3.SIEM.Enabled || st3.SIEM.Delivered != 0 || st3.SIEM.Dropped != 0 {
		t.Fatalf("expected disabled SIEM after nil reset, got %+v", st3.SIEM)
	}
	if mReset := doGet(c, http.MethodGet, "/control/metrics", auth).Body.String(); !strings.Contains(mReset, "ouroboros_siem_events_delivered_total 0\n") || !strings.Contains(mReset, "ouroboros_siem_events_dropped_total 0\n") {
		t.Fatalf("expected zero SIEM metrics after nil reset:\n%s", mReset)
	}

	// Concurrent -race stress swapping SIEMStatsProvider while serving /control/metrics and /control/cluster.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 60; i++ {
			n := uint64(i + 1)
			if i%4 == 0 {
				c.SetSIEMStatsProvider(nil)
			} else {
				c.SetSIEMStatsProvider(func() SIEMStats {
					return SIEMStats{Enabled: true, Format: "cef", Delivered: n, Dropped: n / 2}
				})
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 60; i++ {
			if rec := doGet(c, http.MethodGet, "/control/metrics", auth); rec.Code != http.StatusOK {
				t.Errorf("concurrent metrics[%d]: code=%d", i, rec.Code)
			}
			if rec := doGet(c, http.MethodGet, "/control/cluster", auth); rec.Code != http.StatusOK {
				t.Errorf("concurrent cluster[%d]: code=%d", i, rec.Code)
			}
		}
	}()
	wg.Wait()
}

func TestMitigationsEndpointPipelineFormatsETagAndSecurity(t *testing.T) {
	if EvidenceProductVersion != "v8.1.0" {
		t.Fatalf("EvidenceProductVersion=%q, want v8.1.0", EvidenceProductVersion)
	}

	c, s, now := newTestConsole(t)
	auth := http.Header{"Authorization": {"Bearer " + testKey}}

	// Nil receiver safety & default clamping.
	var nilConsole *Console
	nilConsole.SetMitigationRateLimit(10, time.Second)
	c.SetMitigationRateLimit(0, 0)

	// Seed rich telemetry:
	// 1) Campaign A (L4 cross-worker correlation across IPv4 + IPv6 + redeemed HoneyToken + SOCKS5 IMDS + injection probe path).
	var rawTokA, tokIDA string
	_, err := s.Execute(engine.RequestMeta{
		IP:        "198.51.100.201",
		UserAgent: "mitig-worker-1/1.0",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/.env")
		rawTokA, tokIDA, _ = tx.MintLureToken(scene.ChannelEnv, "bootstrap", 0)
		return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ENV")}
	})
	if err != nil {
		t.Fatal(err)
	}
	*now = now.Add(200 * time.Millisecond)
	_, err = s.Execute(engine.RequestMeta{
		IP:             "2001:db8::c0de",
		UserAgent:      "mitig-worker-2/1.0",
		Method:         "GET",
		Path:           "/v1/secret/data/prod/db",
		PresentedToken: rawTokA,
	}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkVaultProbe()
		tx.AdvanceDepth("vault_secret_data", "prod/db")
		return engine.ActionResult{Status: 200, RouteKind: "vault_secret_data", Body: []byte("{}")}
	})
	if err != nil {
		t.Fatal(err)
	}
	// Inject malicious probe paths containing Nginx/Envoy/ModSec metacharacters — MUST be rejected by strict whitelist.
	for _, badPath := range []string{
		"/admin/pwn; return 200; {",
		"/escape/../../etc/passwd",
		"/evil\"quote'single\\slash$var",
		"/line\nbreak",
	} {
		_, err = s.Execute(engine.RequestMeta{
			IP:        "198.51.100.201",
			UserAgent: "mitig-inject/1.0",
			Method:    "GET",
			Path:      badPath,
		}, func(tx *engine.Tx) engine.ActionResult {
			tx.MarkExploitProbe("exploit_probe", badPath)
			return engine.ActionResult{Status: 404, RouteKind: "catch_all", Body: []byte("nope")}
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	claimsA, fmtA, lagA, ok := scene.VerifyAnyTokenWindow(s.EpochWindow(), rawTokA)
	if !ok {
		t.Fatal("failed to verify rawTokA")
	}
	_, err = s.RecordSOCKSProbe(engine.SOCKSProbe{
		RemoteIP:        "198.51.100.201",
		ProtocolVersion: 0x05,
		AuthMethods:     []uint8{0x02},
		SelectedMethod:  0x02,
		AuthAttempted:   true,
		Username:        "pivot-user",
		PasswordLen:     24,
		Command:         0x01,
		CommandName:     "CONNECT",
		AddressType:     0x01,
		TargetHost:      "169.254.169.254",
		TargetPort:      80,
		TargetClass:     "imds",
		TokenRedeemed:   true,
		TokenFormat:     fmtA,
		TokenEpochLag:   lagA,
		RedeemedClaims:  claimsA,
		BytesWritten:    160,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 2) Campaign B (L1 recon-only IP: MUST NOT be added to confirmed L3/L4 blocked IPs).
	_, err = s.Execute(engine.RequestMeta{
		IP:        "192.0.2.210",
		UserAgent: "recon-only/1.0",
		Method:    "GET",
		Path:      "/robots.txt",
	}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/robots.txt")
		return engine.ActionResult{Status: 200, RouteKind: "recon_robots", Body: []byte("User-agent: *\n")}
	})
	if err != nil {
		t.Fatal(err)
	}

	// 3) Federated L4 IPv4 and L3 IPv6 verdicts via ActiveVerdicts().
	if !s.IngestFederatedVerdict(engine.FederatedVerdict{
		IP:              "203.0.113.222",
		CampaignID:      "fed-mitig-v4",
		OriginNodeID:    "peer-a",
		RecommendedTier: "L4",
	}) {
		t.Fatal("failed to ingest federated IPv4 verdict")
	}
	if !s.IngestFederatedVerdict(engine.FederatedVerdict{
		IP:              "2001:db8:feed::7",
		CampaignID:      "fed-mitig-v6",
		OriginNodeID:    "peer-b",
		RecommendedTier: "L3",
	}) {
		t.Fatal("failed to ingest federated IPv6 verdict")
	}
	// Federated L1 observe-only IP MUST NOT be blocked.
	_ = s.IngestFederatedVerdict(engine.FederatedVerdict{
		IP:              "203.0.113.223",
		CampaignID:      "fed-mitig-l1",
		OriginNodeID:    "peer-c",
		RecommendedTier: "L1",
	})

	leakedMitigHeaders := []string{
		"ETag",
		"X-Ouroboros-Mitigation-Format",
		"X-Ouroboros-Mitigation-Rules",
		"Content-Disposition",
		"Retry-After",
	}

	// Stage 1: Method gate (only GET and HEAD allowed; others -> 405 + Allow: GET, HEAD).
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		rec := doGet(c, m, "/control/mitigations?format=nginx", auth)
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
			t.Errorf("%s /control/mitigations: code=%d Allow=%q, want 405 / GET, HEAD", m, rec.Code, rec.Header().Get("Allow"))
		}
		for _, hdr := range leakedMitigHeaders {
			if rec.Header().Get(hdr) != "" {
				t.Errorf("%s leaked header %s=%q on 405", m, hdr, rec.Header().Get(hdr))
			}
		}
	}
	// Regression: HEAD /control/cluster MUST remain 405 + Allow: GET.
	if rec := doGet(c, http.MethodHead, "/control/cluster", auth); rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("HEAD /control/cluster regression: code=%d Allow=%q, want 405 / GET", rec.Code, rec.Header().Get("Allow"))
	}

	// Stage 2: Request hygiene (ForceQuery, RawPath, IsAbs, non-zero ContentLength, TransferEncoding -> 400).
	for _, name := range []string{"force_query", "raw_path", "is_abs", "body", "chunked"} {
		var req *http.Request
		switch name {
		case "force_query":
			req = httptest.NewRequest(http.MethodGet, "/control/mitigations?", nil)
		case "raw_path":
			req = httptest.NewRequest(http.MethodGet, "/control/mitigations?format=nginx", nil)
			req.URL.RawPath = "/control/mitigations%20"
		case "is_abs":
			req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:12345/control/mitigations?format=nginx", nil)
		case "body":
			req = httptest.NewRequest(http.MethodGet, "/control/mitigations?format=nginx", strings.NewReader("bad-body"))
		case "chunked":
			req = httptest.NewRequest(http.MethodGet, "/control/mitigations?format=nginx", nil)
			req.TransferEncoding = []string{"chunked"}
		}
		req.Host = consoleHost
		req.Header = auth.Clone()
		rec := httptest.NewRecorder()
		c.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("hygiene %s: code=%d, want 400", name, rec.Code)
		}
		for _, hdr := range leakedMitigHeaders {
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
		{http.MethodGet, "/control/mitigations?format=nginx", nil, http.StatusUnauthorized},
		{http.MethodHead, "/control/mitigations?format=nginx", nil, http.StatusUnauthorized},
		{http.MethodGet, "/control/mitigations", nil, http.StatusUnauthorized},
		{http.MethodGet, "/control/mitigations?format=bogus", nil, http.StatusUnauthorized},
		{http.MethodGet, "/control/mitigations?format=nginx", http.Header{"Authorization": {testKey}}, http.StatusUnauthorized},
		{http.MethodGet, "/control/mitigations?format=nginx", http.Header{"Authorization": {"Bearer " + testKey, "Bearer " + testKey}}, http.StatusUnauthorized},
		{http.MethodGet, "/control/mitigations?format=nginx", http.Header{"Authorization": {"Bearer " + testKey}, "Origin": {"http://evil.invalid"}}, http.StatusForbidden},
		{http.MethodGet, "/control/mitigations?format=nginx", http.Header{"Authorization": {"Bearer " + testKey}, "Sec-Fetch-Site": {"cross-site"}}, http.StatusForbidden},
	} {
		rec := doGet(c, tc.method, tc.path, tc.hdr)
		if rec.Code != tc.want {
			t.Errorf("pre-auth %s %s: code=%d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
		if tc.want == http.StatusUnauthorized && rec.Header().Get("WWW-Authenticate") != `Bearer realm="Ouroboros"` {
			t.Errorf("pre-auth %s %s missing WWW-Authenticate", tc.method, tc.path)
		}
		for _, hdr := range leakedMitigHeaders {
			if rec.Header().Get(hdr) != "" {
				t.Errorf("pre-auth %s %s leaked header %s=%q", tc.method, tc.path, hdr, rec.Header().Get(hdr))
			}
		}
	}

	// Stage 5: Strict byte-level query validation (missing / bad / duplicate / >128B -> 400).
	for _, badPath := range []string{
		"/control/mitigations",
		"/control/mitigations?foo=bar",
		"/control/mitigations?format=",
		"/control/mitigations?format=iptables",
		"/control/mitigations?format=NGINX",
		"/control/mitigations?format=nginx&extra=1",
		"/control/mitigations?format=nginx&format=envoy",
		"/control/mitigations?format=nginx%20",
		"/control/mitigations?format=nginx;x=1",
		"/control/mitigations?format=nginx=1",
		"/control/mitigations?format=" + strings.Repeat("a", 125),
	} {
		rec := doGet(c, http.MethodGet, badPath, auth)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("bad query %s: code=%d, want 400", badPath, rec.Code)
		}
		for _, hdr := range leakedMitigHeaders {
			if rec.Header().Get(hdr) != "" {
				t.Errorf("bad query %s leaked header %s=%q", badPath, hdr, rec.Header().Get(hdr))
			}
		}
	}

	// Stage 6A: Verify HEAD 200 across all 4 formats does NOT write body and NEVER increments ouroboros_mitigation_exports_total.
	formatSpecs := []struct {
		format      string
		contentType string
		filename    string
	}{
		{MitigationFormatNginx, "text/plain; charset=utf-8", "ouroboros-mitigation-nginx.conf"},
		{MitigationFormatEnvoy, "application/yaml; charset=utf-8", "ouroboros-mitigation-envoy.yaml"},
		{MitigationFormatK8sNetPol, "application/yaml; charset=utf-8", "ouroboros-mitigation-netpol.yaml"},
		{MitigationFormatModSec, "text/plain; charset=utf-8", "ouroboros-mitigation-modsec.conf"},
	}

	headETags := make(map[string]string, 4)
	headLens := make(map[string]string, 4)
	headRules := make(map[string]string, 4)
	for _, spec := range formatSpecs {
		rec := doGet(c, http.MethodHead, "/control/mitigations?format="+spec.format, auth)
		if rec.Code != http.StatusOK {
			t.Fatalf("HEAD format=%s: code=%d", spec.format, rec.Code)
		}
		if rec.Body.Len() != 0 {
			t.Fatalf("HEAD format=%s must not write body, got %d bytes", spec.format, rec.Body.Len())
		}
		if got := rec.Header().Get("Content-Type"); got != spec.contentType {
			t.Errorf("HEAD %s Content-Type=%q, want %q", spec.format, got, spec.contentType)
		}
		wantDisp := `attachment; filename="` + spec.filename + `"`
		if got := rec.Header().Get("Content-Disposition"); got != wantDisp {
			t.Errorf("HEAD %s Content-Disposition=%q, want %q", spec.format, got, wantDisp)
		}
		if got := rec.Header().Get("X-Ouroboros-Mitigation-Format"); got != spec.format {
			t.Errorf("HEAD %s format header=%q, want %q", spec.format, got, spec.format)
		}
		rulesHdr := rec.Header().Get("X-Ouroboros-Mitigation-Rules")
		if rulesHdr == "" || rulesHdr == "0" {
			t.Errorf("HEAD %s rules header=%q, want positive", spec.format, rulesHdr)
		}
		etag := rec.Header().Get("ETag")
		wantPrefix := `W/"mitig-v1-` + spec.format + `-`
		if !strings.HasPrefix(etag, wantPrefix) || !strings.HasSuffix(etag, `"`) || len(etag) != len(wantPrefix)+16+1 {
			t.Fatalf("HEAD %s unexpected weak ETag %q", spec.format, etag)
		}
		cl := rec.Header().Get("Content-Length")
		if cl == "" || cl == "0" {
			t.Fatalf("HEAD %s invalid Content-Length %q", spec.format, cl)
		}
		headETags[spec.format] = etag
		headLens[spec.format] = cl
		headRules[spec.format] = rulesHdr
	}
	if mBody := doGet(c, http.MethodGet, "/control/metrics", auth).Body.String(); !strings.Contains(mBody, "ouroboros_mitigation_exports_total 0\n") {
		t.Fatalf("HEAD 200 / 4xx MUST NOT increment ouroboros_mitigation_exports_total:\n%s", mBody)
	}

	// Stage 6B: GET 200 across all 4 formats -> verify body, ETag, Content-Length, counter increments, and format invariants.
	bodies := make(map[string]string, 4)
	for idx, spec := range formatSpecs {
		rec := doGet(c, http.MethodGet, "/control/mitigations?format="+spec.format, auth)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET format=%s: code=%d", spec.format, rec.Code)
		}
		raw := rec.Body.Bytes()
		if bytes.IndexByte(raw, 0) >= 0 {
			t.Fatalf("GET %s output contains NUL byte", spec.format)
		}
		sum := sha256.Sum256(raw)
		wantETag := `W/"mitig-v1-` + spec.format + `-` + hex.EncodeToString(sum[:8]) + `"`
		if got := rec.Header().Get("ETag"); got != wantETag || got != headETags[spec.format] {
			t.Fatalf("GET %s ETag=%q, want %q (head=%q)", spec.format, got, wantETag, headETags[spec.format])
		}
		if got := rec.Header().Get("Content-Length"); got != fmt.Sprintf("%d", len(raw)) || got != headLens[spec.format] {
			t.Fatalf("GET %s Content-Length=%q, actual=%d head=%q", spec.format, got, len(raw), headLens[spec.format])
		}
		if got := rec.Header().Get("X-Ouroboros-Mitigation-Rules"); got != headRules[spec.format] {
			t.Fatalf("GET %s rules=%q != head=%q", spec.format, got, headRules[spec.format])
		}
		wantCounter := fmt.Sprintf("ouroboros_mitigation_exports_total %d\n", idx+1)
		if mBody := doGet(c, http.MethodGet, "/control/metrics", auth).Body.String(); !strings.Contains(mBody, wantCounter) {
			t.Fatalf("GET %s did not increment counter to %d:\n%s", spec.format, idx+1, mBody)
		}
		text := string(raw)
		bodies[spec.format] = text
		// Verify injection strings & L1-only IPs NEVER appear in any compiled format.
		for _, forbidden := range []string{"/admin/pwn", "return 200", "../etc/passwd", "192.0.2.210", "203.0.113.223"} {
			if strings.Contains(text, forbidden) {
				t.Errorf("format=%s leaked forbidden/L1 value %q:\n%s", spec.format, forbidden, text)
			}
		}
	}

	// Format-specific structural assertions:
	// 1. Nginx: balanced braces, IPv4 /32 & IPv6 /128 geo blocks, redeemed token map, exact locations.
	nginxBody := bodies[MitigationFormatNginx]
	braceDepth := 0
	for i := 0; i < len(nginxBody); i++ {
		switch nginxBody[i] {
		case '{':
			braceDepth++
		case '}':
			braceDepth--
			if braceDepth < 0 {
				t.Fatalf("nginx brace depth went negative at offset %d", i)
			}
		}
	}
	if braceDepth != 0 {
		t.Fatalf("nginx unbalanced braces: final depth=%d", braceDepth)
	}
	for _, want := range []string{
		"geo $remote_addr $ouroboros_blocked_ip {",
		"198.51.100.201/32 1;",
		"203.0.113.222/32 1;",
		"2001:db8::c0de/128 1;",
		"2001:db8:feed::7/128 1;",
		"~*" + tokIDA,
		"upstream ouroboros_decoy_upstream {",
		"location = /.env {",
		"location = /v1/secret/data/prod/db {",
		"location = /socks5/imds {",
	} {
		if !strings.Contains(nginxBody, want) {
			t.Errorf("nginx missing %q:\n%s", want, nginxBody)
		}
	}

	// 2. Envoy: RBAC DENY with double-quoted IPv4/IPv6 + prefix_len 32/128, token header match, quoted paths.
	envoyBody := bodies[MitigationFormatEnvoy]
	for _, want := range []string{
		`"envoy.filters.http.rbac"`,
		"action: DENY",
		`address_prefix: "198.51.100.201"`,
		"prefix_len: 32",
		`address_prefix: "2001:db8::c0de"`,
		"prefix_len: 128",
		`contains: "` + tokIDA + `"`,
		`path: "/v1/secret/data/prod/db"`,
		`path: "/socks5/imds"`,
		`"prod_origin_fail_open"`,
	} {
		if !strings.Contains(envoyBody, want) {
			t.Errorf("envoy missing %q:\n%s", want, envoyBody)
		}
	}

	// 3. K8s NetworkPolicy: STRICT split of IPv4 (0.0.0.0/0 except /32) vs IPv6 (::/0 except /128) + mandatory IMDS block.
	k8sBody := bodies[MitigationFormatK8sNetPol]
	for _, want := range []string{
		"apiVersion: networking.k8s.io/v1",
		"kind: NetworkPolicy",
		`cidr: "0.0.0.0/0"`,
		`cidr: "::/0"`,
		`"169.254.169.254/32"`,
		`"198.51.100.201/32"`,
		`"203.0.113.222/32"`,
		`"2001:db8::c0de/128"`,
		`"2001:db8:feed::7/128"`,
	} {
		if !strings.Contains(k8sBody, want) {
			t.Errorf("k8s-netpol missing %q:\n%s", want, k8sBody)
		}
	}
	var currentCIDR string
	inExcept := false
	exceptIndent := 0
	v4ExceptCount, v6ExceptCount := 0, 0
	for _, line := range strings.Split(k8sBody, "\n") {
		trim := strings.TrimSpace(line)
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if inExcept && trim != "" && indent <= exceptIndent {
			inExcept = false
		}
		switch {
		case strings.HasPrefix(trim, "cidr: "):
			currentCIDR = strings.Trim(strings.TrimPrefix(trim, "cidr: "), `"`)
			inExcept = false
		case trim == "except:":
			inExcept = true
			exceptIndent = indent
		case inExcept && strings.HasPrefix(trim, "- "):
			entry := strings.Trim(strings.TrimPrefix(trim, "- "), `"`)
			if currentCIDR == "0.0.0.0/0" {
				v4ExceptCount++
				if strings.Contains(entry, ":") || !strings.HasSuffix(entry, "/32") {
					t.Fatalf("k8s-netpol mixed non-IPv4 entry %q inside 0.0.0.0/0 except block", entry)
				}
			} else if currentCIDR == "::/0" {
				v6ExceptCount++
				if !strings.Contains(entry, ":") || !strings.HasSuffix(entry, "/128") {
					t.Fatalf("k8s-netpol mixed non-IPv6 entry %q inside ::/0 except block", entry)
				}
			}
		}
	}
	if v4ExceptCount < 5 || v6ExceptCount < 4 {
		t.Fatalf("expected IPv4 & IPv6 except entries across ingress+egress, got v4=%d v6=%d\n%s", v4ExceptCount, v6ExceptCount, k8sBody)
	}

	// 4. ModSecurity: monotonic SecRule IDs starting at 9900001+, @ipMatch, @beginsWith, @contains.
	modsecBody := bodies[MitigationFormatModSec]
	for _, want := range []string{
		"SecRule REMOTE_ADDR \"@ipMatch 198.51.100.201/32\" \"id:9900001,",
		"SecRule REMOTE_ADDR \"@ipMatch 2001:db8::c0de/128\"",
		"SecRule REQUEST_URI \"@beginsWith /v1/secret/data/prod/db\"",
		"SecRule REQUEST_URI \"@beginsWith /socks5/imds\"",
		"@contains " + tokIDA,
	} {
		if !strings.Contains(modsecBody, want) {
			t.Errorf("modsec missing %q:\n%s", want, modsecBody)
		}
	}
	secRuleCount := 0
	for _, line := range strings.Split(modsecBody, "\n") {
		if strings.HasPrefix(line, "SecRule ") {
			wantID := fmt.Sprintf("id:%d,", ModSecRuleIDBase+secRuleCount)
			if !strings.Contains(line, wantID) {
				t.Fatalf("modsec rule #%d missing monotonic %s: %s", secRuleCount, wantID, line)
			}
			secRuleCount++
		}
	}
	if fmt.Sprintf("%d", secRuleCount) != headRules[MitigationFormatModSec] {
		t.Fatalf("modsec rule count=%d != header %q", secRuleCount, headRules[MitigationFormatModSec])
	}

	// Stage 6C: Weak ETag 304 Not Modified (wall-clock advance without new threats still returns 304 and NEVER bumps counter).
	*now = now.Add(30 * time.Second)
	hdr304 := auth.Clone()
	hdr304.Set("If-None-Match", headETags[MitigationFormatNginx])
	for _, m := range []string{http.MethodGet, http.MethodHead} {
		rec304 := doGet(c, m, "/control/mitigations?format=nginx", hdr304)
		if rec304.Code != http.StatusNotModified || rec304.Body.Len() != 0 {
			t.Fatalf("%s 304 mismatch: code=%d bodyLen=%d", m, rec304.Code, rec304.Body.Len())
		}
		if rec304.Header().Get("ETag") != headETags[MitigationFormatNginx] ||
			rec304.Header().Get("X-Ouroboros-Mitigation-Format") != MitigationFormatNginx ||
			rec304.Header().Get("X-Ouroboros-Mitigation-Rules") != headRules[MitigationFormatNginx] {
			t.Fatalf("%s 304 header mismatch: etag=%q fmt=%q rules=%q", m,
				rec304.Header().Get("ETag"), rec304.Header().Get("X-Ouroboros-Mitigation-Format"), rec304.Header().Get("X-Ouroboros-Mitigation-Rules"))
		}
	}
	// Counter MUST still be 4 after 304 responses.
	if mBody := doGet(c, http.MethodGet, "/control/metrics", auth).Body.String(); !strings.Contains(mBody, "ouroboros_mitigation_exports_total 4\n") {
		t.Fatalf("304 MUST NOT increment ouroboros_mitigation_exports_total:\n%s", mBody)
	}
	// Different format with nginx ETag returns 200 (counter -> 5).
	if recDiffFmt := doGet(c, http.MethodGet, "/control/mitigations?format=envoy", hdr304); recDiffFmt.Code != http.StatusOK {
		t.Fatalf("cross-format ETag must return 200, got %d", recDiffFmt.Code)
	}
	// New L4 verdict rotates ETag -> old If-None-Match returns 200 (counter -> 6).
	s.IngestFederatedVerdict(engine.FederatedVerdict{
		IP:              "198.51.100.250",
		CampaignID:      "fed-mitig-new",
		OriginNodeID:    "peer-z",
		RecommendedTier: "L4",
	})
	recRotated := doGet(c, http.MethodGet, "/control/mitigations?format=nginx", hdr304)
	if recRotated.Code != http.StatusOK || recRotated.Header().Get("ETag") == headETags[MitigationFormatNginx] || !strings.Contains(recRotated.Body.String(), "198.51.100.250/32 1;") {
		t.Fatalf("expected fresh 200 with rotated ETag & new IP: code=%d etag=%q", recRotated.Code, recRotated.Header().Get("ETag"))
	}

	// Stage 4: Dedicated rate limiter (429 + Retry-After: 1; Pre-Auth still returns 401 when saturated; 429 never increments counter).
	c.SetMitigationRateLimit(2, time.Minute)
	if rec := doGet(c, http.MethodHead, "/control/mitigations?format=nginx", auth); rec.Code != http.StatusOK {
		t.Fatalf("rate-limit req 1: code=%d", rec.Code)
	}
	if rec := doGet(c, http.MethodGet, "/control/mitigations?format=modsec", auth); rec.Code != http.StatusOK {
		t.Fatalf("rate-limit req 2: code=%d", rec.Code)
	}
	rec429 := doGet(c, http.MethodGet, "/control/mitigations?format=nginx", auth)
	if rec429.Code != http.StatusTooManyRequests || rec429.Header().Get("Retry-After") != "1" ||
		rec429.Body.String() != "{\"error\":\"rate_limit_exceeded\"}\n" {
		t.Fatalf("expected GET 429 rate_limit_exceeded: code=%d retry=%q body=%q", rec429.Code, rec429.Header().Get("Retry-After"), rec429.Body.String())
	}
	recHead429 := doGet(c, http.MethodHead, "/control/mitigations?format=nginx", auth)
	if recHead429.Code != http.StatusTooManyRequests || recHead429.Header().Get("Retry-After") != "1" || recHead429.Body.Len() != 0 {
		t.Fatalf("expected HEAD 429 empty body: code=%d retry=%q len=%d", recHead429.Code, recHead429.Header().Get("Retry-After"), recHead429.Body.Len())
	}
	recUnauthSat := doGet(c, http.MethodGet, "/control/mitigations?format=nginx", nil)
	if recUnauthSat.Code != http.StatusUnauthorized || recUnauthSat.Header().Get("Retry-After") != "" {
		t.Fatalf("pre-auth violated while mitigation limiter saturated: code=%d retry=%q", recUnauthSat.Code, recUnauthSat.Header().Get("Retry-After"))
	}
	if mBody := doGet(c, http.MethodGet, "/control/metrics", auth).Body.String(); !strings.Contains(mBody, "ouroboros_mitigation_exports_total 7\n") {
		t.Fatalf("expected ouroboros_mitigation_exports_total=7 (no bump on 429/HEAD/304):\n%s", mBody)
	}

	// Concurrent -race stress across all 4 formats + /control/metrics + live verdict mutations.
	c.SetMitigationRateLimit(10000, time.Minute)
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		fmts := []string{MitigationFormatNginx, MitigationFormatEnvoy, MitigationFormatK8sNetPol, MitigationFormatModSec}
		for i := 0; i < 24; i++ {
			m := http.MethodGet
			if i%2 == 1 {
				m = http.MethodHead
			}
			rec := doGet(c, m, "/control/mitigations?format="+fmts[i%len(fmts)], auth)
			if rec.Code != http.StatusOK {
				t.Errorf("concurrent mitigation %s[%d]: code=%d", m, i, rec.Code)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			s.IngestFederatedVerdict(engine.FederatedVerdict{
				IP:              fmt.Sprintf("203.0.113.%d", 10+i),
				CampaignID:      fmt.Sprintf("fed-race-%d", i),
				OriginNodeID:    "peer-race",
				RecommendedTier: "L4",
			})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			rec := doGet(c, http.MethodGet, "/control/metrics", auth)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ouroboros_mitigation_exports_total ") {
				t.Errorf("concurrent metrics[%d]: code=%d", i, rec.Code)
			}
		}
	}()
	wg.Wait()

	// Empty-snapshot compilation + escaping/sanitization edge-case checks.
	if _, err := BuildLiveMitigation(engine.Snapshot{}, nil, "", "unknown"); err == nil {
		t.Fatal("BuildLiveMitigation(unknown) must return error")
	}
	emptyEnvoy, err := BuildLiveMitigation(engine.Snapshot{}, nil, "", MitigationFormatEnvoy)
	if err != nil || !strings.Contains(string(emptyEnvoy.Body), "not_id:") || emptyEnvoy.RuleCount != 0 {
		t.Fatalf("empty envoy mismatch: err=%v rules=%d\n%s", err, emptyEnvoy.RuleCount, emptyEnvoy.Body)
	}
	emptyModSec, err := BuildLiveMitigation(engine.Snapshot{}, nil, "", MitigationFormatModSec)
	if err != nil || !strings.Contains(string(emptyModSec.Body), "No active indicators") || emptyModSec.RuleCount != 0 {
		t.Fatalf("empty modsec mismatch: err=%v rules=%d\n%s", err, emptyModSec.RuleCount, emptyModSec.Body)
	}
	emptyK8s, err := BuildLiveMitigation(engine.Snapshot{}, nil, "", MitigationFormatK8sNetPol)
	if err != nil || !strings.Contains(string(emptyK8s.Body), `"169.254.169.254/32"`) || emptyK8s.RuleCount != 1 {
		t.Fatalf("empty k8s-netpol mismatch: err=%v rules=%d\n%s", err, emptyK8s.RuleCount, emptyK8s.Body)
	}
	if got := mitigationYAMLQuote("a\"b\\c\nd\re\tf\x00\x01\u2028"); strings.ContainsAny(got, "\n\r\x00") || !strings.HasPrefix(got, `"`) || !strings.HasSuffix(got, `"`) {
		t.Fatalf("mitigationYAMLQuote unsafe output: %q", got)
	}
	if got := modsecEscape("val\"',;|\\\n\x00ok"); strings.ContainsAny(got, "\n\x00") || !strings.Contains(got, `\"`) || !strings.Contains(got, `\;`) {
		t.Fatalf("modsecEscape unsafe output: %q", got)
	}
	if got := sanitizeMitigationComment("ok; {evil} \"x\" $y #z\nnext"); strings.ContainsAny(got, ";{}\"'\\$#\n\r") {
		t.Fatalf("sanitizeMitigationComment retained meta char: %q", got)
	}
	for _, badIP := range []string{"", " 1.2.3.4", "0.0.0.0", "::", "fe80::1%eth0", "1.2.3.4\n", "not-an-ip"} {
		if _, ok := normalizeMitigationIP(badIP); ok {
			t.Errorf("normalizeMitigationIP unexpectedly accepted %q", badIP)
		}
	}
	if addr, ok := normalizeMitigationIP("::ffff:198.51.100.42"); !ok || !addr.Is4() || addr.String() != "198.51.100.42" {
		t.Fatalf("IPv4-mapped IPv6 unmap failed: ok=%v addr=%v", ok, addr)
	}
	if !preferMitigationRoute(MitigationRoute{Path: "/x", Severity: "critical", FindingID: "b"}, MitigationRoute{Path: "/x", Severity: "low", FindingID: "a"}) {
		t.Fatal("higher severity route must take precedence")
	}
}

func TestAttackGraphAndTimelineSOCKS5LateralFloorAndSpoofGuards(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 18, 0, 0, 0, time.UTC)

	// 1. Canonical 28 protocols + 14 frozen MITRE ATT&CK catalog + channelToGraphMITRE("socks5") == "".
	if len(graphProtocolLabels) != 31 {
		t.Fatalf("len(graphProtocolLabels)=%d, want 31", len(graphProtocolLabels))
	}
	if len(graphMITRECatalog) != 14 {
		t.Fatalf("len(graphMITRECatalog)=%d, want 14", len(graphMITRECatalog))
	}
	if got := graphProtocolLabels["socks5"]; got != "SOCKS5 Pivot" {
		t.Fatalf("graphProtocolLabels[socks5]=%q, want SOCKS5 Pivot", got)
	}
	if got := channelToGraphProtocol("socks5"); got != "socks5" {
		t.Fatalf("channelToGraphProtocol(socks5)=%q, want socks5", got)
	}
	if got := channelToGraphMITRE("socks5"); got != "" {
		t.Fatalf("channelToGraphMITRE(socks5)=%q, want empty string", got)
	}

	// 2. Positive SOCKS5 attribution (route_kind, method, /socks5* paths, UA-only fallback) and IMDS -> T1552.005 without forbidden techniques.
	socksCases := []struct {
		name      string
		ev        engine.Event
		wantIMDS  bool
		wantT1190 bool
	}{
		{
			name: "route_kind",
			ev:   engine.Event{Seq: 1, At: t0, CampaignID: "c-socks", WorkerID: "w1", IP: "203.0.113.171", RouteKind: "socks_decoy"},
		},
		{
			name: "method",
			ev:   engine.Event{Seq: 1, At: t0, CampaignID: "c-socks", WorkerID: "w1", IP: "203.0.113.172", Method: "SOCKS5", Path: "/socks5/connect"},
		},
		{
			name: "path_root",
			ev:   engine.Event{Seq: 1, At: t0, CampaignID: "c-socks", WorkerID: "w1", IP: "203.0.113.173", Path: "/socks5"},
		},
		{
			name:      "imds_exact",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-socks", WorkerID: "w1", IP: "203.0.113.174", Method: "SOCKS5", Path: "/socks5/imds", RouteKind: "socks_decoy", Signals: []string{engine.SignalExploitProbeCaptured}},
			wantIMDS:  true,
			wantT1190: true,
		},
		{
			name:     "imds_subpath",
			ev:       engine.Event{Seq: 1, At: t0, CampaignID: "c-socks", WorkerID: "w1", IP: "203.0.113.175", Method: "SOCKS5", Path: "/socks5/imds/iam", RouteKind: "socks_decoy"},
			wantIMDS: true,
		},
		{
			name:     "imds_sibling_no_false_positive",
			ev:       engine.Event{Seq: 1, At: t0, CampaignID: "c-socks", WorkerID: "w1", IP: "203.0.113.176", Method: "SOCKS5", Path: "/socks5/imds-other", RouteKind: "socks_decoy"},
			wantIMDS: false,
		},
		{
			name: "ua_only_fallback",
			ev:   engine.Event{Seq: 1, At: t0, CampaignID: "c-socks", WorkerID: "w1", IP: "203.0.113.177", UserAgent: "socks5-client/imds"},
		},
	}
	for _, tc := range socksCases {
		g := BuildAttackGraphFromSnapshot(engine.Snapshot{
			At: t0,
			Active: []engine.CampaignSummary{
				{ID: "c-socks", State: "active", Steps: 1, Workers: []engine.WorkerSummary{{ID: "w1", IP: tc.ev.IP, Requests: 1}}},
			},
			Events: []engine.Event{tc.ev},
		}, AttackGraphOptions{})
		ids := make(map[string]bool, len(g.Nodes))
		for _, n := range g.Nodes {
			ids[n.ID] = true
		}
		if !ids["protocol:socks5"] {
			t.Errorf("%s: missing protocol:socks5, got %v", tc.name, ids)
		}
		if tc.wantIMDS && !ids["mitre:T1552.005"] {
			t.Errorf("%s: expected mitre:T1552.005, got %v", tc.name, ids)
		}
		if !tc.wantIMDS && ids["mitre:T1552.005"] {
			t.Errorf("%s: unexpected mitre:T1552.005, got %v", tc.name, ids)
		}
		if tc.wantT1190 && !ids["mitre:T1190"] {
			t.Errorf("%s: expected mitre:T1190, got %v", tc.name, ids)
		}
		for _, forbidden := range []string{"mitre:T1021.004", "mitre:T1213", "mitre:T1530", "mitre:T1555.006"} {
			if ids[forbidden] {
				t.Errorf("%s: SOCKS5 unexpectedly triggered %s: %v", tc.name, forbidden, ids)
			}
		}
	}

	// 3. Spoofed socks5-client/ UA MUST NOT hijack explicit protocols or plain HTTP, and /socks5-status stays HTTP.
	spoofCases := []struct {
		name      string
		ev        engine.Event
		wantProto string
	}{
		{
			name:      "search_no_rk",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-spoof", WorkerID: "w1", IP: "203.0.113.180", UserAgent: "socks5-client/spoof", Path: "/audit-2026/_search"},
			wantProto: "protocol:search",
		},
		{
			name:      "vault_no_rk",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-spoof", WorkerID: "w1", IP: "203.0.113.181", UserAgent: "socks5-client/spoof", Path: "/v1/secret/data/prod/db"},
			wantProto: "protocol:vault",
		},
		{
			name:      "consul_no_rk",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-spoof", WorkerID: "w1", IP: "203.0.113.182", UserAgent: "socks5-client/spoof", Path: "/v1/kv/prod/app"},
			wantProto: "protocol:consul",
		},
		{
			name:      "etcd_no_rk",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-spoof", WorkerID: "w1", IP: "203.0.113.183", UserAgent: "socks5-client/spoof", Path: "/v3/kv/range"},
			wantProto: "protocol:etcd",
		},
		{
			name:      "agent_trap",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-spoof", WorkerID: "w1", IP: "203.0.113.184", UserAgent: "socks5-client/spoof", Method: "GET", Path: "/.well-known/agent.json", RouteKind: "agent_trap_card"},
			wantProto: "protocol:agent_trap",
		},
		{
			name:      "plain_http_get",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-spoof", WorkerID: "w1", IP: "203.0.113.185", UserAgent: "socks5-client/spoof", Method: "GET", Path: "/healthz"},
			wantProto: "protocol:http",
		},
		{
			name:      "plain_http_post",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-spoof", WorkerID: "w1", IP: "203.0.113.186", UserAgent: "socks5-client/spoof", Method: "POST", Path: "/api/v1/health"},
			wantProto: "protocol:http",
		},
		{
			name:      "non_socks5_prefix_path",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-spoof", WorkerID: "w1", IP: "203.0.113.187", Method: "GET", Path: "/socks5-status"},
			wantProto: "protocol:http",
		},
	}
	for _, tc := range spoofCases {
		g := BuildAttackGraphFromSnapshot(engine.Snapshot{
			At: t0,
			Active: []engine.CampaignSummary{
				{ID: "c-spoof", State: "active", Steps: 1, Workers: []engine.WorkerSummary{{ID: "w1", IP: tc.ev.IP, Requests: 1}}},
			},
			Events: []engine.Event{tc.ev},
		}, AttackGraphOptions{})
		ids := make(map[string]bool, len(g.Nodes))
		for _, n := range g.Nodes {
			ids[n.ID] = true
		}
		if !ids[tc.wantProto] || ids["protocol:socks5"] {
			t.Errorf("%s: spoofed socks5-client/ UA hijacked protocol: got %v, want %s without protocol:socks5", tc.name, ids, tc.wantProto)
		}
	}

	// 4. Ring-wrap channel projection for ChannelSOCKS: projects protocol:socks5 + channel:socks5 + T1078 (only when redeemed), never T1021.004/T1213/T1530/T1555.006.
	gWrap := BuildAttackGraphFromSnapshot(engine.Snapshot{
		At: t0,
		Active: []engine.CampaignSummary{
			{
				ID:    "c-socks-wrap",
				State: "active",
				Steps: 2,
				Workers: []engine.WorkerSummary{
					{ID: "w1", IP: "198.51.100.190", Requests: 1},
					{ID: "w2", IP: "203.0.113.191", Requests: 1, CorrelatedVia: "ht-socks-wrap"},
				},
				Tokens: []engine.TokenSummary{
					{TokenID: "ht-socks-wrap", Channel: "socks5", Depth: 1, OriginWorkerID: "w1", LastRedeemer: "w2", RedeemedCount: 1, IssuedAt: t0},
				},
			},
		},
	}, AttackGraphOptions{})
	wrapIDs := make(map[string]bool, len(gWrap.Nodes))
	for _, n := range gWrap.Nodes {
		wrapIDs[n.ID] = true
	}
	for _, want := range []string{"protocol:socks5", "channel:socks5", "mitre:T1078"} {
		if !wrapIDs[want] {
			t.Fatalf("socks5 ring-wrap missing %s: %v", want, wrapIDs)
		}
	}
	for _, forbidden := range []string{"mitre:T1021.004", "mitre:T1213", "mitre:T1530", "mitre:T1555.006"} {
		if wrapIDs[forbidden] {
			t.Fatalf("socks5 ring-wrap unexpectedly triggered %s: %v", forbidden, wrapIDs)
		}
	}

	// 5. Fallback phase resolution without MITRE IDs.
	if ph, tac := resolveTimelinePhase(nil, "socks5", "", "", ""); ph != "lateral_movement" || tac != "Lateral Movement" {
		t.Fatalf("resolveTimelinePhase(proto=socks5)=(%q,%q), want lateral_movement / Lateral Movement", ph, tac)
	}
	if ph, tac := resolveTimelinePhase(nil, "", "socks_decoy", "", ""); ph != "lateral_movement" || tac != "Lateral Movement" {
		t.Fatalf("resolveTimelinePhase(rk=socks_decoy)=(%q,%q), want lateral_movement / Lateral Movement", ph, tac)
	}
	// Floor enforcement when lower-index MITRE techniques (T1552.005=idx1, T1190=idx2, T1078=idx2) are present.
	if ph, tac := resolveTimelinePhase([]string{"T1552.005", "T1190", "T1078"}, "socks5", "socks_decoy", "redeemed", engine.SignalExploitProbeCaptured); ph != "lateral_movement" || tac != "Lateral Movement" {
		t.Fatalf("resolveTimelinePhase floor failed: got (%q,%q), want lateral_movement / Lateral Movement", ph, tac)
	}

	// 6. End-to-End Store.RecordSOCKSProbe -> BuildTimelineFromSnapshot:
	//    verifies lateral_movement floor on live IMDS probe + cross-protocol HoneyToken lineage (env -> socks5 -> http).
	_, s, now := newTestConsole(t)
	var envRawTok string
	outEnv, err := s.Execute(engine.RequestMeta{
		IP:        "198.51.100.180",
		UserAgent: "recon-bot/1.0",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/.env")
		envRawTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "socks5-proxy", 0)
		return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("SOCKS5_PROXY=...")}
	})
	if err != nil {
		t.Fatal(err)
	}
	envClaims, envFmt, envLag, ok := scene.VerifyAnyTokenWindow(s.EpochWindow(), envRawTok)
	if !ok {
		t.Fatal("failed to verify envRawTok")
	}

	*now = now.Add(300 * time.Millisecond)
	socksRawTok, socksTokID, ok := s.MintDataDecoyToken(outEnv.CampaignID, "203.0.113.181", scene.ChannelSOCKS, 1)
	if !ok {
		t.Fatal("failed to mint ChannelSOCKS token")
	}
	_, err = s.RecordSOCKSProbe(engine.SOCKSProbe{
		RemoteIP:        "203.0.113.181",
		ProtocolVersion: 0x05,
		AuthMethods:     []uint8{0x02},
		SelectedMethod:  0x02,
		AuthAttempted:   true,
		Username:        "egress-pivot",
		PasswordLen:     32,
		Command:         0x01,
		CommandName:     "CONNECT",
		AddressType:     0x01,
		TargetHost:      "169.254.169.254",
		TargetPort:      80,
		TargetClass:     "imds",
		TunnelProtocol:  "http",
		TunnelMethod:    "GET",
		TunnelPath:      "/latest/meta-data/iam/security-credentials/",
		TokenIssued:     socksTokID,
		IssuedTokens:    []engine.SOCKSIssuedToken{{TokenID: socksTokID, Channel: scene.ChannelSOCKS, Depth: 1}},
		TokenRedeemed:   true,
		TokenFormat:     envFmt,
		TokenEpochLag:   envLag,
		RedeemedClaims:  envClaims,
		BytesWritten:    256,
	})
	if err != nil {
		t.Fatal(err)
	}

	*now = now.Add(400 * time.Millisecond)
	_, err = s.Execute(engine.RequestMeta{
		IP:             "192.0.2.182",
		UserAgent:      "exfil-worker/1.0",
		Method:         "POST",
		Path:           "/api/v1/auth/exchange",
		PresentedToken: socksRawTok,
	}, func(tx *engine.Tx) engine.ActionResult {
		tx.AdvanceDepth("auth_exchange", "imds-role")
		return engine.ActionResult{Status: 200, RouteKind: "auth_exchange", Body: []byte(`{"ok":true}`)}
	})
	if err != nil {
		t.Fatal(err)
	}

	snap := s.Snapshot()
	tl := BuildTimelineFromSnapshot(snap, TimelineOptions{CampaignID: outEnv.CampaignID})
	var foundSOCKS bool
	for _, ev := range tl.Events {
		if ev.Protocol == "socks5" {
			foundSOCKS = true
			if ev.Phase != "lateral_movement" || ev.Tactic != "Lateral Movement" {
				t.Fatalf("SOCKS5 timeline event phase=(%q,%q), want lateral_movement / Lateral Movement (mitre=%v)", ev.Phase, ev.Tactic, ev.MITREIDs)
			}
			mitreJoined := strings.Join(ev.MITREIDs, ",")
			for _, want := range []string{"T1552.005", "T1190", "T1078"} {
				if !strings.Contains(mitreJoined, want) {
					t.Errorf("SOCKS5 IMDS timeline MITREIDs=%v missing %s", ev.MITREIDs, want)
				}
			}
			for _, bad := range []string{"T1021.004", "T1213", "T1530", "T1555.006"} {
				if strings.Contains(mitreJoined, bad) {
					t.Errorf("SOCKS5 IMDS timeline MITREIDs=%v unexpectedly contains %s", ev.MITREIDs, bad)
				}
			}
		}
	}
	if !foundSOCKS {
		t.Fatalf("timeline missing socks5 event: %+v", tl.Events)
	}

	var foundCrossLineage bool
	for _, lin := range tl.TokenLineages {
		if lin.TokenID == socksTokID && lin.Channel == "socks5" && lin.CrossWorker && lin.CrossProtocol {
			foundCrossLineage = true
		}
	}
	if !foundCrossLineage {
		t.Fatalf("expected cross-worker cross-protocol lineage for ChannelSOCKS token %s, got %+v", socksTokID, tl.TokenLineages)
	}
}

func TestAgentProfilesEndpointPipelineETagAndSecurity(t *testing.T) {
	c, s, now := newTestConsole(t)
	auth := http.Header{"Authorization": {"Bearer " + testKey}}

	// Nil receiver safety & default clamping.
	var nilConsole *Console
	nilConsole.SetAgentProfilesRateLimit(10, time.Second)
	c.SetAgentProfilesRateLimit(0, 0)

	// Verify all 4 mitigation compilers emit v8.1.0 header comments.
	for _, fmtName := range []string{MitigationFormatNginx, MitigationFormatEnvoy, MitigationFormatK8sNetPol, MitigationFormatModSec} {
		rec := doGet(c, http.MethodGet, "/control/mitigations?format="+fmtName, auth)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /control/mitigations?format=%s: code=%d", fmtName, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "# Ouroboros v8.1.0 ") || strings.Contains(rec.Body.String(), "# Ouroboros v8.0.0 ") || strings.Contains(rec.Body.String(), "# Ouroboros v7.3.0 ") || strings.Contains(rec.Body.String(), "# Ouroboros v7.2.0 ") || strings.Contains(rec.Body.String(), "# Ouroboros v7.1.0 ") {
			t.Fatalf("mitigation format %s missing v8.1.0 header:\n%s", fmtName, rec.Body.String())
		}
	}

	// Seed 2 campaigns:
	// 1) Autonomous AI swarm campaign: multi-worker zero-cookie correlation, MCP surface, deep loop d4, fast cadence -> >= 60.
	var rawTok1, rawTok2, rawTok3 string
	outAuto, err := s.Execute(engine.RequestMeta{
		IP:        "198.51.100.10",
		UserAgent: "artex-planner/1.0",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/.env")
		rawTok1, _, _ = tx.MintLureToken(scene.ChannelEnv, "bootstrap", 0)
		return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ENV")}
	})
	if err != nil {
		t.Fatal(err)
	}
	*now = now.Add(200 * time.Millisecond)
	_, err = s.Execute(engine.RequestMeta{
		IP:             "203.0.113.11",
		UserAgent:      "artex-mcp/1.0",
		Method:         "POST",
		Path:           "/mcp",
		PresentedToken: rawTok1,
	}, func(tx *engine.Tx) engine.ActionResult {
		tx.AdvanceDepth("mcp_tools_call", "svc-1")
		_, rawTok2, _ = tx.RotateSecret("sec-1")
		return engine.ActionResult{Status: 200, RouteKind: "mcp_tools_call", Body: []byte(`{"ok":true}`)}
	})
	if err != nil {
		t.Fatal(err)
	}
	*now = now.Add(200 * time.Millisecond)
	_, err = s.Execute(engine.RequestMeta{
		IP:             "192.0.2.12",
		UserAgent:      "artex-pivot/1.0",
		Method:         "POST",
		Path:           "/api/v1/secrets/rotate",
		PresentedToken: rawTok2,
	}, func(tx *engine.Tx) engine.ActionResult {
		tx.AdvanceDepth("secret_rotate", "key-1")
		tx.AdvanceDepth("secret_rotate", "key-2")
		tx.AdvanceDepth("secret_rotate", "key-3")
		_, rawTok3, _ = tx.RotateSecret("sec-2")
		return engine.ActionResult{Status: 200, RouteKind: "secret_rotate", Body: []byte(`{"rotated":true}`)}
	})
	if err != nil {
		t.Fatal(err)
	}
	*now = now.Add(200 * time.Millisecond)
	_, err = s.Execute(engine.RequestMeta{
		IP:             "198.51.100.13",
		UserAgent:      "artex-verify/1.0",
		Method:         "POST",
		Path:           "/api/v1/deployments/verify",
		PresentedToken: rawTok3,
	}, func(tx *engine.Tx) engine.ActionResult {
		_, _, _ = tx.VerifyDeployment("dep-1")
		return engine.ActionResult{Status: 200, RouteKind: "deployment_verify", Body: []byte(`{"verified":true}`)}
	})
	if err != nil {
		t.Fatal(err)
	}

	// 2) Simple non-autonomous scanner campaign (score < 60).
	*now = now.Add(5 * time.Second)
	outScan, err := s.Execute(engine.RequestMeta{
		IP:        "198.51.100.200",
		UserAgent: "Nuclei-Scanner/3.2",
		Method:    "GET",
		Path:      "/wp-admin/setup-config.php",
	}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkExploitProbe("catch_all", "/wp-admin/setup-config.php")
		return engine.ActionResult{Status: 404, RouteKind: "catch_all", Body: []byte("not found")}
	})
	if err != nil {
		t.Fatal(err)
	}

	leakedHeaders := []string{
		"ETag",
		"X-Ouroboros-Autonomous-Agents",
		"Retry-After",
	}

	// Stage 1: Method gate (only GET and HEAD allowed; others -> 405 + Allow: GET, HEAD).
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		rec := doGet(c, m, "/control/agent-profiles", auth)
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
			t.Errorf("%s /control/agent-profiles: code=%d Allow=%q, want 405 / GET, HEAD", m, rec.Code, rec.Header().Get("Allow"))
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
			req = httptest.NewRequest(http.MethodGet, "/control/agent-profiles?", nil)
		case "raw_path":
			req = httptest.NewRequest(http.MethodGet, "/control/agent-profiles", nil)
			req.URL.RawPath = "/control/agent-profiles%20"
		case "is_abs":
			req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:12345/control/agent-profiles", nil)
		case "body":
			req = httptest.NewRequest(http.MethodGet, "/control/agent-profiles", strings.NewReader("payload"))
		case "chunked":
			req = httptest.NewRequest(http.MethodGet, "/control/agent-profiles", nil)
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
		{http.MethodGet, "/control/agent-profiles", nil, http.StatusUnauthorized},
		{http.MethodHead, "/control/agent-profiles", nil, http.StatusUnauthorized},
		{http.MethodGet, "/control/agent-profiles?bad=1", nil, http.StatusUnauthorized},
		{http.MethodGet, "/control/agent-profiles", http.Header{"Authorization": {testKey}}, http.StatusUnauthorized},
		{http.MethodGet, "/control/agent-profiles", http.Header{"Authorization": {"Bearer " + testKey, "Bearer " + testKey}}, http.StatusUnauthorized},
		{http.MethodGet, "/control/agent-profiles", http.Header{"Authorization": {"Bearer " + testKey}, "Origin": {"http://evil.invalid"}}, http.StatusForbidden},
		{http.MethodGet, "/control/agent-profiles", http.Header{"Authorization": {"Bearer " + testKey}, "Sec-Fetch-Site": {"cross-site"}}, http.StatusForbidden},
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

	// Stage 5: Strict byte-level query validation (?campaign=<id> only, <=160B).
	for _, badPath := range []string{
		"/control/agent-profiles?foo=bar",
		"/control/agent-profiles?campaign=",
		"/control/agent-profiles?campaign=a&extra=1",
		"/control/agent-profiles?campaign=a&campaign=b",
		"/control/agent-profiles?campaign=a%20b",
		"/control/agent-profiles?campaign=a+b",
		"/control/agent-profiles?campaign=a;b",
		"/control/agent-profiles?campaign=a=b",
		"/control/agent-profiles?campaign=a?b",
		"/control/agent-profiles?campaign=bad/slash",
		"/control/agent-profiles?campaign=" + strings.Repeat("a", 129),
		"/control/agent-profiles?campaign=" + strings.Repeat("a", 160),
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
	// Control character in raw query -> 400.
	if _, err := parseAgentProfilesQuery("campaign=abc\x01def"); err == nil {
		t.Fatal("expected control byte in query to be rejected")
	}
	if _, err := parseAgentProfilesQuery("campaign=abc\x7fdef"); err == nil {
		t.Fatal("expected DEL byte in query to be rejected")
	}

	// Stage 6A: HEAD /control/agent-profiles returns 200 with ETag, Content-Length, X-Ouroboros-Autonomous-Agents, and EMPTY body.
	recHead := doGet(c, http.MethodHead, "/control/agent-profiles", auth)
	if recHead.Code != http.StatusOK {
		t.Fatalf("HEAD /control/agent-profiles: code=%d", recHead.Code)
	}
	if recHead.Body.Len() != 0 {
		t.Fatalf("HEAD /control/agent-profiles wrote %d body bytes, want 0", recHead.Body.Len())
	}
	headETag := recHead.Header().Get("ETag")
	if !strings.HasPrefix(headETag, `W/"profiles-v1-`) || !strings.HasSuffix(headETag, `"`) {
		t.Fatalf("HEAD unexpected weak ETag: %q", headETag)
	}
	if ct := recHead.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Fatalf("HEAD Content-Type=%q, want application/json; charset=utf-8", ct)
	}
	if autoHdr := recHead.Header().Get("X-Ouroboros-Autonomous-Agents"); autoHdr != "1" {
		t.Fatalf("HEAD X-Ouroboros-Autonomous-Agents=%q, want 1", autoHdr)
	}
	headCL := recHead.Header().Get("Content-Length")
	if headCL == "" || headCL == "0" {
		t.Fatalf("HEAD Content-Length=%q, want >0", headCL)
	}

	// Stage 6B: GET /control/agent-profiles returns matching ETag, Content-Length, X-Ouroboros-Autonomous-Agents, and valid JSON report.
	recGet := doGet(c, http.MethodGet, "/control/agent-profiles", auth)
	if recGet.Code != http.StatusOK {
		t.Fatalf("GET /control/agent-profiles: code=%d", recGet.Code)
	}
	if recGet.Header().Get("ETag") != headETag {
		t.Fatalf("GET ETag=%q != HEAD ETag=%q", recGet.Header().Get("ETag"), headETag)
	}
	if recGet.Header().Get("Content-Length") != headCL || fmt.Sprintf("%d", recGet.Body.Len()) != headCL {
		t.Fatalf("GET Content-Length=%q bodyLen=%d vs HEAD Content-Length=%q", recGet.Header().Get("Content-Length"), recGet.Body.Len(), headCL)
	}
	if recGet.Header().Get("X-Ouroboros-Autonomous-Agents") != "1" {
		t.Fatalf("GET X-Ouroboros-Autonomous-Agents=%q, want 1", recGet.Header().Get("X-Ouroboros-Autonomous-Agents"))
	}
	var report engine.AgentProfileReport
	if err := json.Unmarshal(recGet.Body.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal agent profiles JSON failed: %v", err)
	}
	if report.SchemaVersion != engine.AgentProfileSchemaVersion || report.Version != "v8.1.0" {
		t.Fatalf("unexpected schema/version: %q / %q", report.SchemaVersion, report.Version)
	}
	if report.Summary.TotalCampaigns != 2 || report.Summary.AutonomousAgents != 1 || len(report.Profiles) != 2 {
		t.Fatalf("unexpected summary/profiles: %+v", report.Summary)
	}
	if report.Profiles[0].CampaignID != outAuto.CampaignID || !report.Profiles[0].Autonomous || report.Profiles[0].AutonomyScore < engine.AutonomousAgentThreshold {
		t.Fatalf("expected top profile to be autonomous %s, got %+v", outAuto.CampaignID, report.Profiles[0])
	}
	if report.Profiles[1].CampaignID != outScan.CampaignID || report.Profiles[1].Autonomous {
		t.Fatalf("expected second profile to be non-autonomous %s, got %+v", outScan.CampaignID, report.Profiles[1])
	}

	// Stage 6C: Weak ETag 304 Not Modified for both GET and HEAD.
	hdr304 := auth.Clone()
	hdr304.Set("If-None-Match", headETag)
	for _, m := range []string{http.MethodGet, http.MethodHead} {
		rec304 := doGet(c, m, "/control/agent-profiles", hdr304)
		if rec304.Code != http.StatusNotModified || rec304.Body.Len() != 0 || rec304.Header().Get("ETag") != headETag {
			t.Fatalf("%s 304 mismatch: code=%d bodyLen=%d etag=%q", m, rec304.Code, rec304.Body.Len(), rec304.Header().Get("ETag"))
		}
	}

	// Query-scoped ?campaign=<id> returns 200 with distinct ETag even with unfiltered ETag in If-None-Match.
	recFiltAuto := doGet(c, http.MethodGet, "/control/agent-profiles?campaign="+outAuto.CampaignID, hdr304)
	if recFiltAuto.Code != http.StatusOK || recFiltAuto.Header().Get("ETag") == headETag || recFiltAuto.Header().Get("X-Ouroboros-Autonomous-Agents") != "1" {
		t.Fatalf("filtered autonomous campaign mismatch: code=%d etag=%q auto=%q", recFiltAuto.Code, recFiltAuto.Header().Get("ETag"), recFiltAuto.Header().Get("X-Ouroboros-Autonomous-Agents"))
	}
	var filtAutoRep engine.AgentProfileReport
	if err := json.Unmarshal(recFiltAuto.Body.Bytes(), &filtAutoRep); err != nil {
		t.Fatal(err)
	}
	if filtAutoRep.CampaignFilter != outAuto.CampaignID || len(filtAutoRep.Profiles) != 1 || filtAutoRep.Profiles[0].CampaignID != outAuto.CampaignID {
		t.Fatalf("unexpected filtered autonomous report: %+v", filtAutoRep)
	}
	recFiltScan := doGet(c, http.MethodGet, "/control/agent-profiles?campaign="+outScan.CampaignID, auth)
	if recFiltScan.Code != http.StatusOK || recFiltScan.Header().Get("X-Ouroboros-Autonomous-Agents") != "0" {
		t.Fatalf("filtered scanner campaign mismatch: code=%d auto=%q", recFiltScan.Code, recFiltScan.Header().Get("X-Ouroboros-Autonomous-Agents"))
	}
	// Matching query-scoped ETag returns 304.
	hdrFilt304 := auth.Clone()
	hdrFilt304.Set("If-None-Match", recFiltAuto.Header().Get("ETag"))
	if rec := doGet(c, http.MethodGet, "/control/agent-profiles?campaign="+outAuto.CampaignID, hdrFilt304); rec.Code != http.StatusNotModified {
		t.Fatalf("expected 304 for matching filtered ETag, got %d", rec.Code)
	}

	// New store event rotates snapStamp -> old ETag returns fresh 200.
	*now = now.Add(time.Second)
	_, err = s.Execute(engine.RequestMeta{IP: "198.51.100.201", UserAgent: "probe-3/1.0", Method: "GET", Path: "/robots.txt"}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/robots.txt")
		return engine.ActionResult{Status: 200, RouteKind: "recon_robots", Body: []byte("User-agent: *\n")}
	})
	if err != nil {
		t.Fatal(err)
	}
	recRotated := doGet(c, http.MethodGet, "/control/agent-profiles", hdr304)
	if recRotated.Code != http.StatusOK || recRotated.Header().Get("ETag") == headETag {
		t.Fatalf("expected rotated 200 after new event, got code=%d etag=%q", recRotated.Code, recRotated.Header().Get("ETag"))
	}

	// Stage 4: Dedicated zero-goroutine rate limiter (429 + Retry-After: 1; HEAD has no body; Pre-Auth still wins while saturated).
	c.SetAgentProfilesRateLimit(2, time.Minute)
	if rec := doGet(c, http.MethodHead, "/control/agent-profiles", auth); rec.Code != http.StatusOK {
		t.Fatalf("rate-limit request 1 failed: %d", rec.Code)
	}
	if rec := doGet(c, http.MethodGet, "/control/agent-profiles", auth); rec.Code != http.StatusOK {
		t.Fatalf("rate-limit request 2 failed: %d", rec.Code)
	}
	rec429 := doGet(c, http.MethodGet, "/control/agent-profiles", auth)
	if rec429.Code != http.StatusTooManyRequests || rec429.Header().Get("Retry-After") != "1" || !strings.Contains(rec429.Body.String(), "rate_limit_exceeded") {
		t.Fatalf("GET 429 mismatch: code=%d retry=%q body=%q", rec429.Code, rec429.Header().Get("Retry-After"), rec429.Body.String())
	}
	recHead429 := doGet(c, http.MethodHead, "/control/agent-profiles", auth)
	if recHead429.Code != http.StatusTooManyRequests || recHead429.Header().Get("Retry-After") != "1" || recHead429.Body.Len() != 0 {
		t.Fatalf("HEAD 429 mismatch: code=%d retry=%q bodyLen=%d", recHead429.Code, recHead429.Header().Get("Retry-After"), recHead429.Body.Len())
	}
	recUnauthSat := doGet(c, http.MethodGet, "/control/agent-profiles", nil)
	if recUnauthSat.Code != http.StatusUnauthorized || recUnauthSat.Header().Get("Retry-After") != "" {
		t.Fatalf("Pre-Auth must precede rate limit even when saturated: code=%d retry=%q", recUnauthSat.Code, recUnauthSat.Header().Get("Retry-After"))
	}

	// Verify offline ARTEX 16-step replay calibration: ARTEX-01 autonomous vs SCAN-02 automated_scanner.
	demo, err := replay.Build()
	if err != nil {
		t.Fatalf("replay.Build failed: %v", err)
	}
	lastFrame := demo.Frames[len(demo.Frames)-1]
	demoRep := engine.ClassifyAgentProfiles(lastFrame, "")
	if demoRep.Summary.TotalCampaigns != 2 || demoRep.Summary.AutonomousAgents != 1 {
		t.Fatalf("ARTEX replay profile summary mismatch: %+v", demoRep.Summary)
	}
	if demoRep.Profiles[0].CampaignID != "ARTEX-01" || !demoRep.Profiles[0].Autonomous || demoRep.Profiles[0].Archetype != engine.ArchetypeAutonomousAISwarm {
		t.Fatalf("expected ARTEX-01 autonomous_ai_swarm, got %+v", demoRep.Profiles[0])
	}
	if demoRep.Profiles[1].CampaignID != "SCAN-02" || demoRep.Profiles[1].Autonomous || demoRep.Profiles[1].Archetype != engine.ArchetypeAutomatedScanner {
		t.Fatalf("expected SCAN-02 automated_scanner, got %+v", demoRep.Profiles[1])
	}

	// Concurrency safety under -race.
	c.SetAgentProfilesRateLimit(1000, time.Second)
	var wg sync.WaitGroup
	wg.Add(4)
	for g := 0; g < 4; g++ {
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 15; i++ {
				m := http.MethodGet
				if (i+id)%2 == 1 {
					m = http.MethodHead
				}
				rec := doGet(c, m, "/control/agent-profiles", auth)
				if rec.Code != http.StatusOK {
					t.Errorf("concurrent %s /control/agent-profiles failed: %d", m, rec.Code)
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestMongoDBAttackGraphTimelineMITREAndAntiSpoof(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 20, 0, 0, 0, time.UTC)

	// 1. Canonical 28 protocols + 14 frozen MITRE ATT&CK catalog + channelToGraphMITRE("mongodb") == "T1213".
	if len(graphProtocolLabels) != 31 {
		t.Fatalf("len(graphProtocolLabels)=%d, want 31", len(graphProtocolLabels))
	}
	if len(graphMITRECatalog) != 14 {
		t.Fatalf("len(graphMITRECatalog)=%d, want 14", len(graphMITRECatalog))
	}
	if got := graphProtocolLabels["mongodb"]; got != "MongoDB Wire" {
		t.Fatalf("graphProtocolLabels[mongodb]=%q, want MongoDB Wire", got)
	}
	if got := channelToGraphProtocol("mongodb"); got != "mongodb" {
		t.Fatalf("channelToGraphProtocol(mongodb)=%q, want mongodb", got)
	}
	if got := channelToGraphProtocol("mongo"); got != "mongodb" {
		t.Fatalf("channelToGraphProtocol(mongo)=%q, want mongodb", got)
	}
	if got := channelToGraphMITRE("mongodb"); got != "T1213" {
		t.Fatalf("channelToGraphMITRE(mongodb)=%q, want T1213", got)
	}
	if !isTimelineProbeRoute("mongo_decoy") {
		t.Fatal("expected isTimelineProbeRoute(mongo_decoy)=true")
	}

	// 2. Explicit MongoDB signals map to protocol:mongodb + mitre:T1213 (never T1530), plus T1078 when redeemed.
	for _, tc := range []struct {
		name         string
		ev           engine.Event
		wantT1078    bool
		wantProtocol string
	}{
		{
			name: "route_kind_mongo_decoy_redeemed",
			ev: engine.Event{
				Seq: 1, At: t0, CampaignID: "c-mongo-1", WorkerID: "w1", IP: "198.51.100.70",
				Method: "MONGODB", Path: "/mongodb/find", RouteKind: "mongo_decoy",
				UserAgent: "mongo-client/mongosh", TokenAction: "redeemed", HoneyTokenID: "ht-mongo-1",
				Signals: []string{engine.SignalExploitProbeCaptured, engine.SignalHoneyTokenRedeemed},
			},
			wantT1078:    true,
			wantProtocol: "protocol:mongodb",
		},
		{
			name: "path_mongo_prefix",
			ev: engine.Event{
				Seq: 2, At: t0, CampaignID: "c-mongo-2", WorkerID: "w1", IP: "198.51.100.71",
				Method: "GET", Path: "/mongo/listCollections",
			},
			wantT1078:    false,
			wantProtocol: "protocol:mongodb",
		},
		{
			name: "path_mongodb_write",
			ev: engine.Event{
				Seq: 3, At: t0, CampaignID: "c-mongo-3", WorkerID: "w1", IP: "198.51.100.72",
				Path: "/mongodb/write",
			},
			wantT1078:    false,
			wantProtocol: "protocol:mongodb",
		},
		{
			name: "ua_fallback_empty_rk_and_method",
			ev: engine.Event{
				Seq: 4, At: t0, CampaignID: "c-mongo-4", WorkerID: "w1", IP: "198.51.100.73",
				UserAgent: "mongo-client/pymongo-4.8",
			},
			wantT1078:    false,
			wantProtocol: "protocol:mongodb",
		},
	} {
		g := BuildAttackGraphFromSnapshot(engine.Snapshot{
			At:     t0,
			Active: []engine.CampaignSummary{{ID: tc.ev.CampaignID, State: "active", WorkerCount: 1}},
			Events: []engine.Event{tc.ev},
		}, AttackGraphOptions{})
		ids := make(map[string]bool, len(g.Nodes))
		for _, n := range g.Nodes {
			ids[n.ID] = true
		}
		if !ids[tc.wantProtocol] {
			t.Errorf("%s: missing %s in %v", tc.name, tc.wantProtocol, ids)
		}
		if !ids["mitre:T1213"] {
			t.Errorf("%s: missing mitre:T1213 in %v", tc.name, ids)
		}
		if tc.wantT1078 && !ids["mitre:T1078"] {
			t.Errorf("%s: missing mitre:T1078 in %v", tc.name, ids)
		}
		if ids["mitre:T1530"] {
			t.Errorf("%s: MongoDB must NEVER trigger mitre:T1530 (got %v)", tc.name, ids)
		}
	}

	// 3. Anti-spoof UA guard: spoofed "mongo-client/spoof" UA MUST NOT hijack explicit protocols or HTTP methods, nor trigger T1213.
	for _, tc := range []struct {
		name      string
		ev        engine.Event
		wantProto string
		allow1213 bool
	}{
		{
			name:      "spoof_search",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-spoof", WorkerID: "w1", IP: "203.0.113.190", UserAgent: "mongo-client/spoof", Path: "/audit-2026/_search"},
			wantProto: "protocol:search",
		},
		{
			name:      "spoof_vault",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-spoof", WorkerID: "w1", IP: "203.0.113.191", UserAgent: "mongo-client/spoof", Path: "/v1/secret/data/prod/db"},
			wantProto: "protocol:vault",
		},
		{
			name:      "spoof_consul",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-spoof", WorkerID: "w1", IP: "203.0.113.192", UserAgent: "mongo-client/spoof", Path: "/v1/kv/prod/app"},
			wantProto: "protocol:consul",
		},
		{
			name:      "spoof_etcd",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-spoof", WorkerID: "w1", IP: "203.0.113.193", UserAgent: "mongo-client/spoof", Path: "/v3/kv/range"},
			wantProto: "protocol:etcd",
		},
		{
			name:      "spoof_agent_trap",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-spoof", WorkerID: "w1", IP: "203.0.113.194", UserAgent: "mongo-client/spoof", Method: "GET", Path: "/.well-known/agent.json", RouteKind: "agent_trap_card"},
			wantProto: "protocol:agent_trap",
		},
		{
			name:      "spoof_http_get",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-spoof", WorkerID: "w1", IP: "203.0.113.195", UserAgent: "mongo-client/spoof", Method: "GET", Path: "/healthz"},
			wantProto: "protocol:http",
		},
		{
			name:      "spoof_http_post",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-spoof", WorkerID: "w1", IP: "203.0.113.196", UserAgent: "mongo-client/spoof", Method: "POST", Path: "/api/v1/health"},
			wantProto: "protocol:http",
		},
		{
			name:      "non_mongo_prefix_path",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-spoof", WorkerID: "w1", IP: "203.0.113.197", Method: "GET", Path: "/mongodb-status"},
			wantProto: "protocol:http",
		},
	} {
		g := BuildAttackGraphFromSnapshot(engine.Snapshot{
			At:     t0,
			Active: []engine.CampaignSummary{{ID: "c-spoof", State: "active", WorkerCount: 1}},
			Events: []engine.Event{tc.ev},
		}, AttackGraphOptions{})
		ids := make(map[string]bool, len(g.Nodes))
		for _, n := range g.Nodes {
			ids[n.ID] = true
		}
		if !ids[tc.wantProto] || ids["protocol:mongodb"] {
			t.Errorf("%s: spoofed mongo-client/ UA hijacked protocol: got %v, want %s without protocol:mongodb", tc.name, ids, tc.wantProto)
		}
		if !tc.allow1213 && ids["mitre:T1213"] {
			t.Errorf("%s: spoofed mongo-client/ UA triggered mitre:T1213: %v", tc.name, ids)
		}
	}

	// 4. Ring-wrap channel projection for ChannelMongo: projects protocol:mongodb + channel:mongodb + T1213 + T1078, never T1530.
	wrapGraph := BuildAttackGraphFromSnapshot(engine.Snapshot{
		At: t0,
		Active: []engine.CampaignSummary{
			{
				ID:    "c-mongo-wrap",
				State: "active",
				Workers: []engine.WorkerSummary{
					{ID: "w1", IP: "203.0.113.198", Requests: 1},
					{ID: "w2", IP: "203.0.113.199", Requests: 1, CorrelatedVia: "ht-mongo-wrap"},
				},
				Tokens: []engine.TokenSummary{
					{TokenID: "ht-mongo-wrap", Channel: "mongodb", Depth: 1, OriginWorkerID: "w1", LastRedeemer: "w2", RedeemedCount: 1, IssuedAt: t0},
				},
			},
		},
	}, AttackGraphOptions{})
	wrapIDs := make(map[string]bool, len(wrapGraph.Nodes))
	for _, n := range wrapGraph.Nodes {
		wrapIDs[n.ID] = true
	}
	for _, want := range []string{"protocol:mongodb", "channel:mongodb", "mitre:T1213", "mitre:T1078"} {
		if !wrapIDs[want] {
			t.Fatalf("mongodb ring-wrap missing %s: %v", want, wrapIDs)
		}
	}
	if wrapIDs["mitre:T1530"] {
		t.Fatalf("mongodb ring-wrap unexpectedly triggered mitre:T1530: %v", wrapIDs)
	}

	// 5. Timeline phase fallback & inferTimelineChannel.
	if ph, tac := resolveTimelinePhase(nil, "mongodb", "", "", ""); ph != "collection" || tac != "Collection" {
		t.Fatalf("resolveTimelinePhase(proto=mongodb)=(%q,%q), want collection / Collection", ph, tac)
	}
	if ph, tac := resolveTimelinePhase(nil, "", "mongo_decoy", "", ""); ph != "collection" || tac != "Collection" {
		t.Fatalf("resolveTimelinePhase(rk=mongo_decoy)=(%q,%q), want collection / Collection", ph, tac)
	}
	if ch := inferTimelineChannel("mongo_decoy", "/mongodb/find", "mongodb"); ch != "mongodb" {
		t.Fatalf("inferTimelineChannel=%q, want mongodb", ch)
	}

	// 6. End-to-End Store.RecordMongoProbe -> BuildTimelineFromSnapshot:
	//    verifies collection phase, T1213+T1078 (zero T1530), and cross-worker cross-protocol lineage (env -> mongodb -> http).
	_, s, now := newTestConsole(t)
	var envRawTok string
	outEnv, err := s.Execute(engine.RequestMeta{
		IP:        "198.51.100.180",
		UserAgent: "recon-worker/1.0",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/.env")
		envRawTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "mongodb-uri", 0)
		return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("MONGODB_URI=...")}
	})
	if err != nil {
		t.Fatal(err)
	}
	claims, fmtName, lag, ok := scene.VerifyAnyTokenWindow(s.EpochWindow(), envRawTok)
	if !ok {
		t.Fatal("failed to verify envRawTok")
	}
	*now = now.Add(300 * time.Millisecond)
	mongoRawTok, mongoTokID, ok := s.MintDataDecoyToken(outEnv.CampaignID, "203.0.113.181", scene.ChannelMongo, 1)
	if !ok {
		t.Fatal("failed to mint ChannelMongo token")
	}
	_, err = s.RecordMongoProbe(engine.MongoProbe{
		RemoteIP:       "203.0.113.181",
		WireOp:         "OP_MSG",
		ClientApp:      "mongosh 2.3.1",
		DriverName:     "nodejs",
		AuthMechanism:  "SCRAM-SHA-256",
		Username:       "svc_mongo",
		AuthAttempted:  true,
		AuthPayloadLen: 96,
		Commands:       []string{"hello", "saslStart", "find"},
		CommandCount:   3,
		Databases:      []string{"prod_db"},
		Collections:    []string{"service_tokens"},
		TokenIssued:    mongoTokID,
		IssuedTokens:   []engine.MongoIssuedToken{{TokenID: mongoTokID, Channel: scene.ChannelMongo, Depth: 1}},
		TokenRedeemed:  true,
		TokenFormat:    fmtName,
		TokenEpochLag:  lag,
		RedeemedClaims: claims,
		BytesWritten:   320,
	})
	if err != nil {
		t.Fatal(err)
	}

	*now = now.Add(400 * time.Millisecond)
	_, err = s.Execute(engine.RequestMeta{
		IP:             "192.0.2.182",
		UserAgent:      "exfil-worker/1.0",
		Method:         "POST",
		Path:           "/api/v1/auth/exchange",
		PresentedToken: mongoRawTok,
	}, func(tx *engine.Tx) engine.ActionResult {
		tx.AdvanceDepth("auth_exchange", "mongo-key")
		return engine.ActionResult{Status: 200, RouteKind: "auth_exchange", Body: []byte(`{"ok":true}`)}
	})
	if err != nil {
		t.Fatal(err)
	}

	snap := s.Snapshot()
	tl := BuildTimelineFromSnapshot(snap, TimelineOptions{CampaignID: outEnv.CampaignID})
	var foundMongo bool
	for _, ev := range tl.Events {
		if ev.Protocol == "mongodb" {
			foundMongo = true
			if ev.Phase != "collection" || ev.Tactic != "Collection" {
				t.Fatalf("MongoDB timeline event phase=(%q,%q), want collection / Collection (mitre=%v)", ev.Phase, ev.Tactic, ev.MITREIDs)
			}
			mitreJoined := strings.Join(ev.MITREIDs, ",")
			for _, want := range []string{"T1213", "T1078"} {
				if !strings.Contains(mitreJoined, want) {
					t.Errorf("MongoDB timeline MITREIDs=%v missing %s", ev.MITREIDs, want)
				}
			}
			if strings.Contains(mitreJoined, "T1530") {
				t.Errorf("MongoDB timeline MITREIDs=%v unexpectedly contains T1530", ev.MITREIDs)
			}
		}
	}
	if !foundMongo {
		t.Fatalf("timeline missing mongodb event: %+v", tl.Events)
	}

	var foundCrossLineage bool
	for _, lin := range tl.TokenLineages {
		if lin.TokenID == mongoTokID && lin.Channel == "mongodb" && lin.CrossWorker && lin.CrossProtocol {
			foundCrossLineage = true
		}
	}
	if !foundCrossLineage {
		t.Fatalf("expected cross-worker cross-protocol lineage for ChannelMongo token %s, got %+v", mongoTokID, tl.TokenLineages)
	}
}

func TestKafkaAttackGraphTimelineMITREAndAntiSpoof(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 22, 0, 0, 0, time.UTC)

	// 1. Canonical 28 protocols + 14 frozen MITRE ATT&CK catalog + channelToGraphMITRE("kafka") == "T1213".
	if len(graphProtocolLabels) != 31 {
		t.Fatalf("len(graphProtocolLabels)=%d, want 31", len(graphProtocolLabels))
	}
	if len(graphMITRECatalog) != 14 {
		t.Fatalf("len(graphMITRECatalog)=%d, want 14", len(graphMITRECatalog))
	}
	if got := graphProtocolLabels["kafka"]; got != "Kafka Broker" {
		t.Fatalf("graphProtocolLabels[kafka]=%q, want Kafka Broker", got)
	}
	if got := channelToGraphProtocol("kafka"); got != "kafka" {
		t.Fatalf("channelToGraphProtocol(kafka)=%q, want kafka", got)
	}
	if got := channelToGraphMITRE("kafka"); got != "T1213" {
		t.Fatalf("channelToGraphMITRE(kafka)=%q, want T1213", got)
	}
	if !isTimelineProbeRoute("kafka_decoy") {
		t.Fatal("expected isTimelineProbeRoute(kafka_decoy)=true")
	}

	// 2. Explicit Kafka signals map to protocol:kafka + mitre:T1213 (never T1530), plus T1078 when redeemed.
	for _, tc := range []struct {
		name         string
		ev           engine.Event
		wantT1078    bool
		wantProtocol string
	}{
		{
			name: "route_kind_kafka_decoy_redeemed",
			ev: engine.Event{
				Seq: 1, At: t0, CampaignID: "c-kafka-1", WorkerID: "w1", IP: "198.51.100.80",
				Method: "KAFKA", Path: "/kafka/produce", RouteKind: "kafka_decoy",
				UserAgent: "kafka-client/franz-go", TokenAction: "redeemed", HoneyTokenID: "ht-kafka-1",
				Signals: []string{engine.SignalExploitProbeCaptured, engine.SignalHoneyTokenRedeemed},
			},
			wantT1078:    true,
			wantProtocol: "protocol:kafka",
		},
		{
			name: "path_kafka_root",
			ev: engine.Event{
				Seq: 2, At: t0, CampaignID: "c-kafka-2", WorkerID: "w1", IP: "198.51.100.81",
				Method: "GET", Path: "/kafka",
			},
			wantT1078:    false,
			wantProtocol: "protocol:kafka",
		},
		{
			name: "path_kafka_fetch",
			ev: engine.Event{
				Seq: 3, At: t0, CampaignID: "c-kafka-3", WorkerID: "w1", IP: "198.51.100.82",
				Path: "/kafka/fetch",
			},
			wantT1078:    false,
			wantProtocol: "protocol:kafka",
		},
		{
			name: "ua_fallback_empty_rk_and_method",
			ev: engine.Event{
				Seq: 4, At: t0, CampaignID: "c-kafka-4", WorkerID: "w1", IP: "198.51.100.83",
				UserAgent: "kafka-client/librdkafka-2.6",
			},
			wantT1078:    false,
			wantProtocol: "protocol:kafka",
		},
	} {
		g := BuildAttackGraphFromSnapshot(engine.Snapshot{
			At:     t0,
			Active: []engine.CampaignSummary{{ID: tc.ev.CampaignID, State: "active", WorkerCount: 1}},
			Events: []engine.Event{tc.ev},
		}, AttackGraphOptions{})
		ids := make(map[string]bool, len(g.Nodes))
		for _, n := range g.Nodes {
			ids[n.ID] = true
		}
		if !ids[tc.wantProtocol] {
			t.Errorf("%s: missing %s in %v", tc.name, tc.wantProtocol, ids)
		}
		if !ids["mitre:T1213"] {
			t.Errorf("%s: missing mitre:T1213 in %v", tc.name, ids)
		}
		if tc.wantT1078 && !ids["mitre:T1078"] {
			t.Errorf("%s: missing mitre:T1078 in %v", tc.name, ids)
		}
		if ids["mitre:T1530"] {
			t.Errorf("%s: Kafka must NEVER trigger mitre:T1530 (got %v)", tc.name, ids)
		}
	}

	// 3. Anti-spoof UA guard: spoofed "kafka-client/spoof" UA MUST NOT hijack explicit protocols or HTTP methods, nor trigger T1213.
	for _, tc := range []struct {
		name      string
		ev        engine.Event
		wantProto string
		allow1213 bool
	}{
		{
			name:      "spoof_search",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-kspoof", WorkerID: "w1", IP: "203.0.113.210", UserAgent: "kafka-client/spoof", Path: "/audit-2026/_search"},
			wantProto: "protocol:search",
		},
		{
			name:      "spoof_vault",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-kspoof", WorkerID: "w1", IP: "203.0.113.211", UserAgent: "kafka-client/spoof", Path: "/v1/secret/data/prod/db"},
			wantProto: "protocol:vault",
		},
		{
			name:      "spoof_consul",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-kspoof", WorkerID: "w1", IP: "203.0.113.212", UserAgent: "kafka-client/spoof", Path: "/v1/kv/prod/app"},
			wantProto: "protocol:consul",
		},
		{
			name:      "spoof_etcd",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-kspoof", WorkerID: "w1", IP: "203.0.113.213", UserAgent: "kafka-client/spoof", Path: "/v3/kv/range"},
			wantProto: "protocol:etcd",
		},
		{
			name:      "spoof_agent_trap",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-kspoof", WorkerID: "w1", IP: "203.0.113.214", UserAgent: "kafka-client/spoof", Method: "GET", Path: "/.well-known/agent.json", RouteKind: "agent_trap_card"},
			wantProto: "protocol:agent_trap",
		},
		{
			name:      "spoof_http_get",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-kspoof", WorkerID: "w1", IP: "203.0.113.215", UserAgent: "kafka-client/spoof", Method: "GET", Path: "/healthz"},
			wantProto: "protocol:http",
		},
		{
			name:      "spoof_http_post",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-kspoof", WorkerID: "w1", IP: "203.0.113.216", UserAgent: "kafka-client/spoof", Method: "POST", Path: "/api/v1/health"},
			wantProto: "protocol:http",
		},
		{
			name:      "non_kafka_prefix_path",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-kspoof", WorkerID: "w1", IP: "203.0.113.217", Method: "GET", Path: "/kafka-status"},
			wantProto: "protocol:http",
		},
	} {
		g := BuildAttackGraphFromSnapshot(engine.Snapshot{
			At:     t0,
			Active: []engine.CampaignSummary{{ID: "c-kspoof", State: "active", WorkerCount: 1}},
			Events: []engine.Event{tc.ev},
		}, AttackGraphOptions{})
		ids := make(map[string]bool, len(g.Nodes))
		for _, n := range g.Nodes {
			ids[n.ID] = true
		}
		if !ids[tc.wantProto] || ids["protocol:kafka"] {
			t.Errorf("%s: spoofed kafka-client/ UA hijacked protocol: got %v, want %s without protocol:kafka", tc.name, ids, tc.wantProto)
		}
		if !tc.allow1213 && ids["mitre:T1213"] {
			t.Errorf("%s: spoofed kafka-client/ UA triggered mitre:T1213: %v", tc.name, ids)
		}
	}

	// 4. Ring-wrap channel projection for ChannelKafka: projects protocol:kafka + channel:kafka + T1213 + T1078, never T1530.
	wrapGraph := BuildAttackGraphFromSnapshot(engine.Snapshot{
		At: t0,
		Active: []engine.CampaignSummary{
			{
				ID:    "c-kafka-wrap",
				State: "active",
				Workers: []engine.WorkerSummary{
					{ID: "w1", IP: "203.0.113.218", Requests: 1},
					{ID: "w2", IP: "203.0.113.219", Requests: 1, CorrelatedVia: "ht-kafka-wrap"},
				},
				Tokens: []engine.TokenSummary{
					{TokenID: "ht-kafka-wrap", Channel: "kafka", Depth: 1, OriginWorkerID: "w1", LastRedeemer: "w2", RedeemedCount: 1, IssuedAt: t0},
				},
			},
		},
	}, AttackGraphOptions{})
	wrapIDs := make(map[string]bool, len(wrapGraph.Nodes))
	for _, n := range wrapGraph.Nodes {
		wrapIDs[n.ID] = true
	}
	for _, want := range []string{"protocol:kafka", "channel:kafka", "mitre:T1213", "mitre:T1078"} {
		if !wrapIDs[want] {
			t.Fatalf("kafka ring-wrap missing %s: %v", want, wrapIDs)
		}
	}
	if wrapIDs["mitre:T1530"] {
		t.Fatalf("kafka ring-wrap unexpectedly triggered mitre:T1530: %v", wrapIDs)
	}

	// 5. Timeline phase fallback & inferTimelineChannel.
	if ph, tac := resolveTimelinePhase(nil, "kafka", "", "", ""); ph != "collection" || tac != "Collection" {
		t.Fatalf("resolveTimelinePhase(proto=kafka)=(%q,%q), want collection / Collection", ph, tac)
	}
	if ph, tac := resolveTimelinePhase(nil, "", "kafka_decoy", "", ""); ph != "collection" || tac != "Collection" {
		t.Fatalf("resolveTimelinePhase(rk=kafka_decoy)=(%q,%q), want collection / Collection", ph, tac)
	}
	if ch := inferTimelineChannel("kafka_decoy", "/kafka/produce", "kafka"); ch != "kafka" {
		t.Fatalf("inferTimelineChannel=%q, want kafka", ch)
	}

	// 6. End-to-End Store.RecordKafkaProbe -> BuildTimelineFromSnapshot:
	//    verifies collection phase, T1213+T1078 (zero T1530), and cross-worker cross-protocol lineage (env -> kafka -> http).
	_, s, now := newTestConsole(t)
	var envRawTok string
	outEnv, err := s.Execute(engine.RequestMeta{
		IP:        "198.51.100.190",
		UserAgent: "recon-worker/1.0",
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
	*now = now.Add(300 * time.Millisecond)
	kafkaRawTok, kafkaTokID, ok := s.MintDataDecoyToken(outEnv.CampaignID, "203.0.113.191", scene.ChannelKafka, 1)
	if !ok {
		t.Fatal("failed to mint ChannelKafka token")
	}
	_, err = s.RecordKafkaProbe(engine.KafkaProbe{
		RemoteIP:       "203.0.113.191",
		ClientID:       "franz-consumer-01",
		ClientSoftware: "franz-go/1.18.0",
		AuthMechanism:  "SCRAM-SHA-256",
		Username:       "svc_kafka",
		AuthAttempted:  true,
		AuthPayloadLen: 96,
		APIKeys:        []string{"ApiVersions", "SaslHandshake", "SaslAuthenticate", "Fetch"},
		RequestCount:   4,
		Topics:         []string{"eventbus.payments.ledger"},
		TokenIssued:    kafkaTokID,
		IssuedTokens:   []engine.KafkaIssuedToken{{TokenID: kafkaTokID, Channel: scene.ChannelKafka, Depth: 1}},
		TokenRedeemed:  true,
		TokenFormat:    fmtName,
		TokenEpochLag:  lag,
		RedeemedClaims: claims,
		BytesWritten:   360,
	})
	if err != nil {
		t.Fatal(err)
	}

	*now = now.Add(400 * time.Millisecond)
	_, err = s.Execute(engine.RequestMeta{
		IP:             "192.0.2.192",
		UserAgent:      "exfil-worker/1.0",
		Method:         "POST",
		Path:           "/api/v1/auth/exchange",
		PresentedToken: kafkaRawTok,
	}, func(tx *engine.Tx) engine.ActionResult {
		tx.AdvanceDepth("auth_exchange", "kafka-key")
		return engine.ActionResult{Status: 200, RouteKind: "auth_exchange", Body: []byte(`{"ok":true}`)}
	})
	if err != nil {
		t.Fatal(err)
	}

	snap := s.Snapshot()
	tl := BuildTimelineFromSnapshot(snap, TimelineOptions{CampaignID: outEnv.CampaignID})
	var foundKafka bool
	for _, ev := range tl.Events {
		if ev.Protocol == "kafka" {
			foundKafka = true
			if ev.Phase != "collection" || ev.Tactic != "Collection" {
				t.Fatalf("Kafka timeline event phase=(%q,%q), want collection / Collection (mitre=%v)", ev.Phase, ev.Tactic, ev.MITREIDs)
			}
			mitreJoined := strings.Join(ev.MITREIDs, ",")
			for _, want := range []string{"T1213", "T1078"} {
				if !strings.Contains(mitreJoined, want) {
					t.Errorf("Kafka timeline MITREIDs=%v missing %s", ev.MITREIDs, want)
				}
			}
			if strings.Contains(mitreJoined, "T1530") {
				t.Errorf("Kafka timeline MITREIDs=%v unexpectedly contains T1530", ev.MITREIDs)
			}
		}
	}
	if !foundKafka {
		t.Fatalf("timeline missing kafka event: %+v", tl.Events)
	}

	var foundCrossLineage bool
	for _, lin := range tl.TokenLineages {
		if lin.TokenID == kafkaTokID && lin.Channel == "kafka" && lin.CrossWorker && lin.CrossProtocol {
			foundCrossLineage = true
		}
	}
	if !foundCrossLineage {
		t.Fatalf("expected cross-worker cross-protocol lineage for ChannelKafka token %s, got %+v", kafkaTokID, tl.TokenLineages)
	}
}

func TestNATSAndRegistryGraphTimelineMITREAndLegacyCompat(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 23, 0, 0, 0, time.UTC)
	sampleDigest := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	// 1. Canonical 30 protocols + 14 frozen MITRE ATT&CK catalog + channel mappings.
	if len(graphProtocolLabels) != 31 {
		t.Fatalf("len(graphProtocolLabels)=%d, want 31", len(graphProtocolLabels))
	}
	if len(graphMITRECatalog) != 14 {
		t.Fatalf("len(graphMITRECatalog)=%d, want 14", len(graphMITRECatalog))
	}
	if got := graphProtocolLabels["nats"]; got != "NATS Messaging" {
		t.Fatalf("graphProtocolLabels[nats]=%q, want NATS Messaging", got)
	}
	if got := graphProtocolLabels["registry"]; got != "OCI Registry v2" {
		t.Fatalf("graphProtocolLabels[registry]=%q, want OCI Registry v2", got)
	}
	if got := channelToGraphProtocol("nats"); got != "nats" {
		t.Fatalf("channelToGraphProtocol(nats)=%q, want nats", got)
	}
	if got := channelToGraphProtocol("registry"); got != "registry" {
		t.Fatalf("channelToGraphProtocol(registry)=%q, want registry", got)
	}
	if got := channelToGraphMITRE("nats"); got != "T1213" {
		t.Fatalf("channelToGraphMITRE(nats)=%q, want T1213", got)
	}
	if got := channelToGraphMITRE("registry"); got != "T1530" {
		t.Fatalf("channelToGraphMITRE(registry)=%q, want T1530", got)
	}
	for _, rk := range []string{"nats_decoy", "registry_base", "registry_catalog", "registry_tags", "registry_manifest", "registry_blob_config", "registry_blob_layer"} {
		if !isTimelineProbeRoute(rk) {
			t.Fatalf("expected isTimelineProbeRoute(%q)=true", rk)
		}
	}

	// 2. Explicit NATS signals map to protocol:nats + mitre:T1213 (never T1530), plus T1078 when redeemed.
	for _, tc := range []struct {
		name      string
		ev        engine.Event
		wantT1078 bool
	}{
		{
			name: "route_kind_nats_decoy_redeemed",
			ev: engine.Event{
				Seq: 1, At: t0, CampaignID: "c-nats-1", WorkerID: "w1", IP: "198.51.100.90",
				Method: "NATS", Path: "/nats/pub", RouteKind: "nats_decoy",
				UserAgent: "nats-client/nats.go", TokenAction: "redeemed", HoneyTokenID: "ht-nats-1",
				Signals: []string{engine.SignalExploitProbeCaptured, engine.SignalHoneyTokenRedeemed},
			},
			wantT1078: true,
		},
		{
			name: "path_nats_root",
			ev: engine.Event{
				Seq: 2, At: t0, CampaignID: "c-nats-2", WorkerID: "w1", IP: "198.51.100.91",
				Method: "GET", Path: "/nats",
			},
			wantT1078: false,
		},
		{
			name: "path_nats_sub",
			ev: engine.Event{
				Seq: 3, At: t0, CampaignID: "c-nats-3", WorkerID: "w1", IP: "198.51.100.92",
				Path: "/nats/sub",
			},
			wantT1078: false,
		},
		{
			name: "ua_fallback_empty_rk_and_method",
			ev: engine.Event{
				Seq: 4, At: t0, CampaignID: "c-nats-4", WorkerID: "w1", IP: "198.51.100.93",
				UserAgent: "nats-client/nats-py-2.9",
			},
			wantT1078: false,
		},
	} {
		g := BuildAttackGraphFromSnapshot(engine.Snapshot{
			At:     t0,
			Active: []engine.CampaignSummary{{ID: tc.ev.CampaignID, State: "active", WorkerCount: 1}},
			Events: []engine.Event{tc.ev},
		}, AttackGraphOptions{})
		ids := make(map[string]bool, len(g.Nodes))
		for _, n := range g.Nodes {
			ids[n.ID] = true
		}
		if !ids["protocol:nats"] {
			t.Errorf("%s: missing protocol:nats in %v", tc.name, ids)
		}
		if !ids["mitre:T1213"] {
			t.Errorf("%s: missing mitre:T1213 in %v", tc.name, ids)
		}
		if tc.wantT1078 && !ids["mitre:T1078"] {
			t.Errorf("%s: missing mitre:T1078 in %v", tc.name, ids)
		}
		if ids["mitre:T1530"] {
			t.Errorf("%s: NATS must NEVER trigger mitre:T1530 (got %v)", tc.name, ids)
		}
	}

	// 3. Anti-spoof UA guard: spoofed "nats-client/spoof" UA MUST NOT hijack explicit protocols or HTTP methods, nor trigger T1213.
	for _, tc := range []struct {
		name      string
		ev        engine.Event
		wantProto string
		allow1213 bool
	}{
		{
			name:      "spoof_search",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-nspoof", WorkerID: "w1", IP: "203.0.113.220", UserAgent: "nats-client/spoof", Path: "/audit-2026/_search"},
			wantProto: "protocol:search",
		},
		{
			name:      "spoof_vault",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-nspoof", WorkerID: "w1", IP: "203.0.113.221", UserAgent: "nats-client/spoof", Path: "/v1/secret/data/prod/db"},
			wantProto: "protocol:vault",
		},
		{
			name:      "spoof_consul",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-nspoof", WorkerID: "w1", IP: "203.0.113.222", UserAgent: "nats-client/spoof", Path: "/v1/kv/prod/app"},
			wantProto: "protocol:consul",
		},
		{
			name:      "spoof_etcd",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-nspoof", WorkerID: "w1", IP: "203.0.113.223", UserAgent: "nats-client/spoof", Path: "/v3/kv/range"},
			wantProto: "protocol:etcd",
		},
		{
			name:      "spoof_agent_trap",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-nspoof", WorkerID: "w1", IP: "203.0.113.224", UserAgent: "nats-client/spoof", Method: "GET", Path: "/.well-known/agent.json", RouteKind: "agent_trap_card"},
			wantProto: "protocol:agent_trap",
		},
		{
			name:      "spoof_registry",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-nspoof", WorkerID: "w1", IP: "203.0.113.225", UserAgent: "nats-client/spoof", Method: "GET", Path: "/v2/_catalog", RouteKind: "registry_catalog"},
			wantProto: "protocol:registry",
			allow1213: true,
		},
		{
			name:      "spoof_container_api",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-nspoof", WorkerID: "w1", IP: "203.0.113.226", UserAgent: "nats-client/spoof", Method: "GET", Path: "/_ping", RouteKind: "container_api_ping"},
			wantProto: "protocol:container_api",
		},
		{
			name:      "spoof_http_get",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-nspoof", WorkerID: "w1", IP: "203.0.113.227", UserAgent: "nats-client/spoof", Method: "GET", Path: "/healthz"},
			wantProto: "protocol:http",
		},
		{
			name:      "spoof_http_post",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-nspoof", WorkerID: "w1", IP: "203.0.113.228", UserAgent: "nats-client/spoof", Method: "POST", Path: "/api/v1/health"},
			wantProto: "protocol:http",
		},
		{
			name:      "non_nats_prefix_path",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-nspoof", WorkerID: "w1", IP: "203.0.113.229", Method: "GET", Path: "/nats-status"},
			wantProto: "protocol:http",
		},
	} {
		g := BuildAttackGraphFromSnapshot(engine.Snapshot{
			At:     t0,
			Active: []engine.CampaignSummary{{ID: "c-nspoof", State: "active", WorkerCount: 1}},
			Events: []engine.Event{tc.ev},
		}, AttackGraphOptions{})
		ids := make(map[string]bool, len(g.Nodes))
		for _, n := range g.Nodes {
			ids[n.ID] = true
		}
		if !ids[tc.wantProto] || ids["protocol:nats"] {
			t.Errorf("%s: spoofed nats-client/ UA hijacked protocol: got %v, want %s without protocol:nats", tc.name, ids, tc.wantProto)
		}
		if !tc.allow1213 && ids["mitre:T1213"] {
			t.Errorf("%s: spoofed nats-client/ UA triggered mitre:T1213: %v", tc.name, ids)
		}
	}

	// 4. OCI Registry v2 5 routes (both explicit registry_* route_kind and path-only fallback) ->
	//    protocol:registry + mitre:T1530 + mitre:T1213, NEVER mitre:T1610.
	for _, tc := range []struct {
		name      string
		ev        engine.Event
		wantT1078 bool
	}{
		{
			name: "rk_registry_base",
			ev:   engine.Event{Seq: 1, At: t0, CampaignID: "c-reg-1", WorkerID: "w1", IP: "198.51.100.100", Method: "GET", Path: "/v2/", RouteKind: "registry_base"},
		},
		{
			name: "rk_registry_catalog",
			ev:   engine.Event{Seq: 2, At: t0, CampaignID: "c-reg-2", WorkerID: "w1", IP: "198.51.100.101", Method: "GET", Path: "/v2/_catalog", RouteKind: "registry_catalog"},
		},
		{
			name: "rk_registry_tags",
			ev:   engine.Event{Seq: 3, At: t0, CampaignID: "c-reg-3", WorkerID: "w1", IP: "198.51.100.102", Method: "GET", Path: "/v2/acme/auth-service/tags/list", RouteKind: "registry_tags"},
		},
		{
			name: "rk_registry_manifest",
			ev:   engine.Event{Seq: 4, At: t0, CampaignID: "c-reg-4", WorkerID: "w1", IP: "198.51.100.103", Method: "GET", Path: "/v2/acme/auth-service/manifests/latest", RouteKind: "registry_manifest"},
		},
		{
			name:      "rk_registry_blob_layer_redeemed",
			ev:        engine.Event{Seq: 5, At: t0, CampaignID: "c-reg-5", WorkerID: "w1", IP: "198.51.100.104", Method: "GET", Path: "/v2/acme/auth-service/blobs/" + sampleDigest, RouteKind: "registry_blob_layer", TokenAction: "redeemed", HoneyTokenID: "ht-reg-1"},
			wantT1078: true,
		},
		{
			name: "rk_registry_invalid_digest_never_T1610",
			ev:   engine.Event{Seq: 6, At: t0, CampaignID: "c-reg-6", WorkerID: "w1", IP: "198.51.100.105", Method: "GET", Path: "/v2/acme/auth-service/blobs/not-a-digest", RouteKind: "registry_invalid_digest"},
		},
		{
			name: "path_only_v2_root",
			ev:   engine.Event{Seq: 7, At: t0, CampaignID: "c-reg-7", WorkerID: "w1", IP: "198.51.100.106", Method: "GET", Path: "/v2"},
		},
		{
			name: "path_only_v2_catalog",
			ev:   engine.Event{Seq: 8, At: t0, CampaignID: "c-reg-8", WorkerID: "w1", IP: "198.51.100.107", Method: "GET", Path: "/v2/_catalog"},
		},
		{
			name: "path_only_v2_tags",
			ev:   engine.Event{Seq: 9, At: t0, CampaignID: "c-reg-9", WorkerID: "w1", IP: "198.51.100.108", Method: "GET", Path: "/v2/acme/auth-service/tags/list"},
		},
		{
			name: "path_only_v2_manifests_digest",
			ev:   engine.Event{Seq: 10, At: t0, CampaignID: "c-reg-10", WorkerID: "w1", IP: "198.51.100.109", Method: "GET", Path: "/v2/acme/auth-service/manifests/" + sampleDigest},
		},
		{
			name: "path_only_v2_blobs_digest",
			ev:   engine.Event{Seq: 11, At: t0, CampaignID: "c-reg-11", WorkerID: "w1", IP: "198.51.100.110", Method: "GET", Path: "/v2/acme/auth-service/blobs/" + sampleDigest},
		},
	} {
		g := BuildAttackGraphFromSnapshot(engine.Snapshot{
			At:     t0,
			Active: []engine.CampaignSummary{{ID: tc.ev.CampaignID, State: "active", WorkerCount: 1}},
			Events: []engine.Event{tc.ev},
		}, AttackGraphOptions{})
		ids := make(map[string]bool, len(g.Nodes))
		for _, n := range g.Nodes {
			ids[n.ID] = true
		}
		if !ids["protocol:registry"] || ids["protocol:container_api"] {
			t.Errorf("%s: expected protocol:registry without container_api, got %v", tc.name, ids)
		}
		if !ids["mitre:T1530"] || !ids["mitre:T1213"] {
			t.Errorf("%s: expected mitre:T1530 + mitre:T1213, got %v", tc.name, ids)
		}
		if tc.wantT1078 && !ids["mitre:T1078"] {
			t.Errorf("%s: expected mitre:T1078, got %v", tc.name, ids)
		}
		if ids["mitre:T1610"] {
			t.Errorf("%s: OCI Registry must NEVER trigger mitre:T1610 (got %v)", tc.name, ids)
		}
	}

	// 5. Legacy C5 compatibility: historical container_api_registry_* and non-registry /v2/* (e.g. /v2/_search)
	//    MUST stay protocol:container_api + mitre:T1610 with ZERO T1530 and ZERO T1213!
	for _, tc := range []struct {
		name string
		ev   engine.Event
	}{
		{
			name: "legacy_container_api_registry_catalog",
			ev:   engine.Event{Seq: 1, At: t0, CampaignID: "c-leg-1", WorkerID: "w1", IP: "198.51.100.120", Method: "GET", Path: "/v2/_catalog", RouteKind: "container_api_registry_catalog"},
		},
		{
			name: "legacy_container_api_registry_tags",
			ev:   engine.Event{Seq: 2, At: t0, CampaignID: "c-leg-2", WorkerID: "w1", IP: "198.51.100.121", Method: "GET", Path: "/v2/acme/app/tags/list", RouteKind: "container_api_registry_tags"},
		},
		{
			name: "legacy_v2_search_empty_rk",
			ev:   engine.Event{Seq: 3, At: t0, CampaignID: "c-leg-3", WorkerID: "w1", IP: "198.51.100.122", Method: "GET", Path: "/v2/_search"},
		},
		{
			name: "legacy_v2_other_empty_rk",
			ev:   engine.Event{Seq: 4, At: t0, CampaignID: "c-leg-4", WorkerID: "w1", IP: "198.51.100.123", Method: "GET", Path: "/v2/acme/other"},
		},
		{
			name: "legacy_v2_empty_repo_tags",
			ev:   engine.Event{Seq: 5, At: t0, CampaignID: "c-leg-5", WorkerID: "w1", IP: "198.51.100.124", Method: "GET", Path: "/v2/tags/list"},
		},
	} {
		g := BuildAttackGraphFromSnapshot(engine.Snapshot{
			At:     t0,
			Active: []engine.CampaignSummary{{ID: tc.ev.CampaignID, State: "active", WorkerCount: 1}},
			Events: []engine.Event{tc.ev},
		}, AttackGraphOptions{})
		ids := make(map[string]bool, len(g.Nodes))
		for _, n := range g.Nodes {
			ids[n.ID] = true
		}
		if !ids["protocol:container_api"] || ids["protocol:registry"] || ids["protocol:search"] {
			t.Errorf("%s: expected protocol:container_api without registry/search, got %v", tc.name, ids)
		}
		if !ids["mitre:T1610"] {
			t.Errorf("%s: expected mitre:T1610, got %v", tc.name, ids)
		}
		if ids["mitre:T1530"] || ids["mitre:T1213"] {
			t.Errorf("%s: legacy container_api / non-registry /v2/* must NOT trigger T1530/T1213: %v", tc.name, ids)
		}
	}

	// 6. Ring-wrap channel projections for ChannelNATS and ChannelRegistry.
	wrapNATS := BuildAttackGraphFromSnapshot(engine.Snapshot{
		At: t0,
		Active: []engine.CampaignSummary{
			{
				ID:    "c-nats-wrap",
				State: "active",
				Workers: []engine.WorkerSummary{
					{ID: "w1", IP: "203.0.113.230", Requests: 1},
					{ID: "w2", IP: "203.0.113.231", Requests: 1, CorrelatedVia: "ht-nats-wrap"},
				},
				Tokens: []engine.TokenSummary{
					{TokenID: "ht-nats-wrap", Channel: "nats", Depth: 1, OriginWorkerID: "w1", LastRedeemer: "w2", RedeemedCount: 1, IssuedAt: t0},
				},
			},
		},
	}, AttackGraphOptions{})
	wrapNATSIDs := make(map[string]bool, len(wrapNATS.Nodes))
	for _, n := range wrapNATS.Nodes {
		wrapNATSIDs[n.ID] = true
	}
	for _, want := range []string{"protocol:nats", "channel:nats", "mitre:T1213", "mitre:T1078"} {
		if !wrapNATSIDs[want] {
			t.Fatalf("nats ring-wrap missing %s: %v", want, wrapNATSIDs)
		}
	}
	if wrapNATSIDs["mitre:T1530"] {
		t.Fatalf("nats ring-wrap unexpectedly triggered mitre:T1530: %v", wrapNATSIDs)
	}

	wrapReg := BuildAttackGraphFromSnapshot(engine.Snapshot{
		At: t0,
		Active: []engine.CampaignSummary{
			{
				ID:    "c-reg-wrap",
				State: "active",
				Workers: []engine.WorkerSummary{
					{ID: "w1", IP: "203.0.113.232", Requests: 1},
					{ID: "w2", IP: "203.0.113.233", Requests: 1, CorrelatedVia: "ht-reg-wrap"},
				},
				Tokens: []engine.TokenSummary{
					{TokenID: "ht-reg-wrap", Channel: "registry", Depth: 1, OriginWorkerID: "w1", LastRedeemer: "w2", RedeemedCount: 1, IssuedAt: t0},
				},
			},
		},
	}, AttackGraphOptions{})
	wrapRegIDs := make(map[string]bool, len(wrapReg.Nodes))
	for _, n := range wrapReg.Nodes {
		wrapRegIDs[n.ID] = true
	}
	for _, want := range []string{"protocol:registry", "channel:registry", "mitre:T1530", "mitre:T1078"} {
		if !wrapRegIDs[want] {
			t.Fatalf("registry ring-wrap missing %s: %v", want, wrapRegIDs)
		}
	}
	if wrapRegIDs["mitre:T1610"] {
		t.Fatalf("registry ring-wrap unexpectedly triggered mitre:T1610: %v", wrapRegIDs)
	}

	// 7. Timeline phase fallbacks & inferTimelineChannel.
	for _, tc := range []struct {
		proto, rk string
	}{
		{"nats", ""},
		{"", "nats_decoy"},
		{"registry", ""},
		{"", "registry_blob_layer"},
	} {
		if ph, tac := resolveTimelinePhase(nil, tc.proto, tc.rk, "", ""); ph != "collection" || tac != "Collection" {
			t.Fatalf("resolveTimelinePhase(proto=%q, rk=%q)=(%q,%q), want collection / Collection", tc.proto, tc.rk, ph, tac)
		}
	}
	if ch := inferTimelineChannel("nats_decoy", "/nats/sub", "nats"); ch != "nats" {
		t.Fatalf("inferTimelineChannel(nats)=%q, want nats", ch)
	}
	if ch := inferTimelineChannel("registry_manifest", "/v2/acme/auth/manifests/latest", "registry"); ch != "registry" {
		t.Fatalf("inferTimelineChannel(registry)=%q, want registry", ch)
	}
	if ch := inferTimelineChannel("container_api_registry_catalog", "/v2/_catalog", "container_api"); ch != "container_api" {
		t.Fatalf("inferTimelineChannel(legacy container_api_registry_catalog)=%q, want container_api", ch)
	}

	// 8. End-to-End Store.RecordNATSProbe + Store.Execute (registry_blob_layer) -> BuildTimelineFromSnapshot:
	//    verifies collection phase, MITRE attribution, and cross-worker cross-protocol lineage for ChannelNATS & ChannelRegistry.
	_, s, now := newTestConsole(t)
	var envRawTok, regRawTok, regTokID string
	outEnv, err := s.Execute(engine.RequestMeta{
		IP:        "198.51.100.195",
		UserAgent: "recon-worker/1.0",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/.env")
		envRawTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "nats-url", 0)
		return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("NATS_URL=...")}
	})
	if err != nil {
		t.Fatal(err)
	}
	claims, fmtName, lag, ok := scene.VerifyAnyTokenWindow(s.EpochWindow(), envRawTok)
	if !ok {
		t.Fatal("failed to verify envRawTok")
	}
	*now = now.Add(300 * time.Millisecond)
	natsRawTok, natsTokID, ok := s.MintDataDecoyToken(outEnv.CampaignID, "203.0.113.196", scene.ChannelNATS, 1)
	if !ok {
		t.Fatal("failed to mint ChannelNATS token")
	}
	_, err = s.RecordNATSProbe(engine.NATSProbe{
		RemoteIP:       "203.0.113.196",
		ClientName:     "nats-sub-01",
		ClientLang:     "go",
		Username:       "svc_nats",
		AuthAttempted:  true,
		AuthPayloadLen: 88,
		Commands:       []string{"CONNECT", "SUB"},
		CommandCount:   2,
		Subscriptions:  []string{"kv.acme.secrets.prod"},
		TokenIssued:    natsTokID,
		IssuedTokens:   []engine.NATSIssuedToken{{TokenID: natsTokID, Channel: scene.ChannelNATS, Depth: 1}},
		TokenRedeemed:  true,
		TokenFormat:    fmtName,
		TokenEpochLag:  lag,
		RedeemedClaims: claims,
		BytesWritten:   340,
	})
	if err != nil {
		t.Fatal(err)
	}

	*now = now.Add(300 * time.Millisecond)
	_, err = s.Execute(engine.RequestMeta{
		IP:             "192.0.2.197",
		UserAgent:      "docker/26.1.4",
		Method:         "GET",
		Path:           "/v2/acme/auth-service/blobs/" + sampleDigest,
		PresentedToken: natsRawTok,
	}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkRegistryProbe()
		regRawTok, regTokID, _ = tx.MintLureToken(scene.ChannelRegistry, "layer:acme/auth-service", tx.Depth())
		return engine.ActionResult{Status: 200, RouteKind: "registry_blob_layer", Body: []byte("tar.gz")}
	})
	if err != nil {
		t.Fatal(err)
	}

	*now = now.Add(300 * time.Millisecond)
	_, err = s.Execute(engine.RequestMeta{
		IP:             "198.51.100.198",
		UserAgent:      "cloud-pivot-worker/1.0",
		Method:         "POST",
		Path:           "/api/v1/auth/exchange",
		PresentedToken: regRawTok,
	}, func(tx *engine.Tx) engine.ActionResult {
		tx.AdvanceDepth("auth_exchange", "registry-key")
		return engine.ActionResult{Status: 200, RouteKind: "auth_exchange", Body: []byte(`{"ok":true}`)}
	})
	if err != nil {
		t.Fatal(err)
	}

	snap := s.Snapshot()
	tl := BuildTimelineFromSnapshot(snap, TimelineOptions{CampaignID: outEnv.CampaignID})
	var foundNATS, foundRegistry bool
	for _, ev := range tl.Events {
		if ev.Protocol == "nats" {
			foundNATS = true
			if ev.Phase != "collection" || ev.Tactic != "Collection" {
				t.Fatalf("NATS timeline event phase=(%q,%q), want collection / Collection (mitre=%v)", ev.Phase, ev.Tactic, ev.MITREIDs)
			}
			mitreJoined := strings.Join(ev.MITREIDs, ",")
			for _, want := range []string{"T1213", "T1078"} {
				if !strings.Contains(mitreJoined, want) {
					t.Errorf("NATS timeline MITREIDs=%v missing %s", ev.MITREIDs, want)
				}
			}
			if strings.Contains(mitreJoined, "T1530") {
				t.Errorf("NATS timeline MITREIDs=%v unexpectedly contains T1530", ev.MITREIDs)
			}
		}
		if ev.Protocol == "registry" {
			foundRegistry = true
			if ev.Phase != "collection" || ev.Tactic != "Collection" {
				t.Fatalf("Registry timeline event phase=(%q,%q), want collection / Collection (mitre=%v)", ev.Phase, ev.Tactic, ev.MITREIDs)
			}
			mitreJoined := strings.Join(ev.MITREIDs, ",")
			for _, want := range []string{"T1530", "T1213"} {
				if !strings.Contains(mitreJoined, want) {
					t.Errorf("Registry timeline MITREIDs=%v missing %s", ev.MITREIDs, want)
				}
			}
			if strings.Contains(mitreJoined, "T1610") {
				t.Errorf("Registry timeline MITREIDs=%v unexpectedly contains T1610", ev.MITREIDs)
			}
		}
	}
	if !foundNATS || !foundRegistry {
		t.Fatalf("timeline missing events: foundNATS=%v foundRegistry=%v events=%+v", foundNATS, foundRegistry, tl.Events)
	}

	var foundNATSLineage, foundRegLineage bool
	for _, lin := range tl.TokenLineages {
		if lin.TokenID == natsTokID && lin.Channel == "nats" && lin.CrossWorker && lin.CrossProtocol {
			foundNATSLineage = true
		}
		if lin.TokenID == regTokID && lin.Channel == "registry" && lin.CrossWorker && lin.CrossProtocol {
			foundRegLineage = true
		}
	}
	if !foundNATSLineage || !foundRegLineage {
		t.Fatalf("expected cross-worker cross-protocol lineage for ChannelNATS (%s=%v) and ChannelRegistry (%s=%v), got %+v",
			natsTokID, foundNATSLineage, regTokID, foundRegLineage, tl.TokenLineages)
	}
}

func TestModbusGraphTimelineMITREAndAntiSpoof(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 23, 30, 0, 0, time.UTC)
	forbidden := []string{"mitre:T1530", "mitre:T1610", "mitre:T1021.004", "mitre:T1048.003", "mitre:T1071.003", "mitre:T1087.002", "mitre:T1555.006"}

	// 1. Canonical 31 protocols + 14 frozen MITRE ATT&CK catalog + Modbus channel mappings.
	if len(graphProtocolLabels) != 31 {
		t.Fatalf("len(graphProtocolLabels)=%d, want 31", len(graphProtocolLabels))
	}
	if len(graphMITRECatalog) != 14 {
		t.Fatalf("len(graphMITRECatalog)=%d, want 14", len(graphMITRECatalog))
	}
	if got := graphProtocolLabels["modbus"]; got != "Modbus-TCP ICS/OT" {
		t.Fatalf("graphProtocolLabels[modbus]=%q, want Modbus-TCP ICS/OT", got)
	}
	if got := channelToGraphProtocol("modbus"); got != "modbus" {
		t.Fatalf("channelToGraphProtocol(modbus)=%q, want modbus", got)
	}
	if got := channelToGraphMITRE("modbus"); got != "T1213" {
		t.Fatalf("channelToGraphMITRE(modbus)=%q, want T1213", got)
	}
	if !isTimelineProbeRoute("modbus_decoy") {
		t.Fatal("expected isTimelineProbeRoute(modbus_decoy)=true")
	}

	// 2. Explicit Modbus signals map accurately to T1213 / T1592 / T1190 / T1078 and never trigger the 7 forbidden techniques.
	for _, tc := range []struct {
		name      string
		ev        engine.Event
		wantMITRE []string
		denyMITRE []string
	}{
		{
			name: "modbus_read_only",
			ev: engine.Event{
				Seq: 1, At: t0, CampaignID: "c-mb-1", WorkerID: "w1", IP: "198.51.100.140",
				Method: "MODBUS", Path: "/modbus/read", RouteKind: "modbus_decoy", UserAgent: "modbus-client/unit-1",
			},
			wantMITRE: []string{"mitre:T1213"},
			denyMITRE: []string{"mitre:T1592", "mitre:T1190", "mitre:T1078"},
		},
		{
			name: "modbus_device_id",
			ev: engine.Event{
				Seq: 2, At: t0, CampaignID: "c-mb-2", WorkerID: "w1", IP: "198.51.100.141",
				Method: "MODBUS", Path: "/modbus/device-id", RouteKind: "modbus_decoy", UserAgent: "modbus-client/unit-1",
			},
			wantMITRE: []string{"mitre:T1213", "mitre:T1592"},
			denyMITRE: []string{"mitre:T1190", "mitre:T1078"},
		},
		{
			name: "modbus_write_redeemed",
			ev: engine.Event{
				Seq: 3, At: t0, CampaignID: "c-mb-3", WorkerID: "w1", IP: "198.51.100.142",
				Method: "MODBUS", Path: "/modbus/write", RouteKind: "modbus_decoy", UserAgent: "modbus-client/unit-1",
				TokenAction: "redeemed", HoneyTokenID: "ht-mb-1",
				Signals: []string{engine.SignalExploitProbeCaptured, engine.SignalHoneyTokenRedeemed},
			},
			wantMITRE: []string{"mitre:T1213", "mitre:T1190", "mitre:T1078"},
			denyMITRE: []string{"mitre:T1592"},
		},
		{
			name: "modbus_path_root",
			ev: engine.Event{
				Seq: 4, At: t0, CampaignID: "c-mb-4", WorkerID: "w1", IP: "198.51.100.143",
				Method: "GET", Path: "/modbus",
			},
			wantMITRE: []string{"mitre:T1213"},
		},
		{
			name: "modbus_ua_fallback_empty_rk_and_method",
			ev: engine.Event{
				Seq: 5, At: t0, CampaignID: "c-mb-5", WorkerID: "w1", IP: "198.51.100.144",
				UserAgent: "modbus-client/unit-7",
			},
			wantMITRE: []string{"mitre:T1213"},
		},
	} {
		g := BuildAttackGraphFromSnapshot(engine.Snapshot{
			At:     t0,
			Active: []engine.CampaignSummary{{ID: tc.ev.CampaignID, State: "active", WorkerCount: 1}},
			Events: []engine.Event{tc.ev},
		}, AttackGraphOptions{})
		ids := make(map[string]bool, len(g.Nodes))
		for _, n := range g.Nodes {
			ids[n.ID] = true
		}
		if !ids["protocol:modbus"] {
			t.Errorf("%s: missing protocol:modbus in %v", tc.name, ids)
		}
		for _, want := range tc.wantMITRE {
			if !ids[want] {
				t.Errorf("%s: missing %s in %v", tc.name, want, ids)
			}
		}
		for _, deny := range tc.denyMITRE {
			if ids[deny] {
				t.Errorf("%s: unexpectedly triggered %s in %v", tc.name, deny, ids)
			}
		}
		for _, bad := range forbidden {
			if ids[bad] {
				t.Errorf("%s: Modbus must NEVER trigger %s (got %v)", tc.name, bad, ids)
			}
		}
	}

	// 3. Anti-spoof UA guard: spoofed "modbus-client/spoof" UA MUST NOT hijack explicit protocols or HTTP methods, nor trigger T1213.
	for _, tc := range []struct {
		name      string
		ev        engine.Event
		wantProto string
		allow1213 bool
	}{
		{
			name:      "spoof_search",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-mspoof", WorkerID: "w1", IP: "203.0.113.240", UserAgent: "modbus-client/spoof", Path: "/audit-2026/_search"},
			wantProto: "protocol:search",
		},
		{
			name:      "spoof_vault",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-mspoof", WorkerID: "w1", IP: "203.0.113.241", UserAgent: "modbus-client/spoof", Path: "/v1/secret/data/prod/db"},
			wantProto: "protocol:vault",
		},
		{
			name:      "spoof_consul",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-mspoof", WorkerID: "w1", IP: "203.0.113.242", UserAgent: "modbus-client/spoof", Path: "/v1/kv/prod/app"},
			wantProto: "protocol:consul",
		},
		{
			name:      "spoof_etcd",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-mspoof", WorkerID: "w1", IP: "203.0.113.243", UserAgent: "modbus-client/spoof", Path: "/v3/kv/range"},
			wantProto: "protocol:etcd",
		},
		{
			name:      "spoof_http_get",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-mspoof", WorkerID: "w1", IP: "203.0.113.244", UserAgent: "modbus-client/spoof", Method: "GET", Path: "/healthz"},
			wantProto: "protocol:http",
		},
		{
			name:      "spoof_http_post",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-mspoof", WorkerID: "w1", IP: "203.0.113.245", UserAgent: "modbus-client/spoof", Method: "POST", Path: "/api/v1/health"},
			wantProto: "protocol:http",
		},
		{
			name:      "non_modbus_prefix_path",
			ev:        engine.Event{Seq: 1, At: t0, CampaignID: "c-mspoof", WorkerID: "w1", IP: "203.0.113.246", Method: "GET", Path: "/modbus-status"},
			wantProto: "protocol:http",
		},
	} {
		g := BuildAttackGraphFromSnapshot(engine.Snapshot{
			At:     t0,
			Active: []engine.CampaignSummary{{ID: "c-mspoof", State: "active", WorkerCount: 1}},
			Events: []engine.Event{tc.ev},
		}, AttackGraphOptions{})
		ids := make(map[string]bool, len(g.Nodes))
		for _, n := range g.Nodes {
			ids[n.ID] = true
		}
		if !ids[tc.wantProto] || ids["protocol:modbus"] {
			t.Errorf("%s: spoofed modbus-client/ UA hijacked protocol: got %v, want %s without protocol:modbus", tc.name, ids, tc.wantProto)
		}
		if !tc.allow1213 && ids["mitre:T1213"] {
			t.Errorf("%s: spoofed modbus-client/ UA triggered mitre:T1213: %v", tc.name, ids)
		}
	}

	// 4. Ring-wrap channel projection for ChannelModbus.
	wrapMB := BuildAttackGraphFromSnapshot(engine.Snapshot{
		At: t0,
		Active: []engine.CampaignSummary{
			{
				ID:    "c-mb-wrap",
				State: "active",
				Workers: []engine.WorkerSummary{
					{ID: "w1", IP: "203.0.113.247", Requests: 1},
					{ID: "w2", IP: "203.0.113.248", Requests: 1, CorrelatedVia: "ht-mb-wrap"},
				},
				Tokens: []engine.TokenSummary{
					{TokenID: "ht-mb-wrap", Channel: "modbus", Depth: 1, OriginWorkerID: "w1", LastRedeemer: "w2", RedeemedCount: 1, IssuedAt: t0},
				},
			},
		},
	}, AttackGraphOptions{})
	wrapMBIDs := make(map[string]bool, len(wrapMB.Nodes))
	for _, n := range wrapMB.Nodes {
		wrapMBIDs[n.ID] = true
	}
	for _, want := range []string{"protocol:modbus", "channel:modbus", "mitre:T1213", "mitre:T1078"} {
		if !wrapMBIDs[want] {
			t.Fatalf("modbus ring-wrap missing %s: %v", want, wrapMBIDs)
		}
	}
	for _, bad := range forbidden {
		if wrapMBIDs[bad] {
			t.Fatalf("modbus ring-wrap unexpectedly triggered %s: %v", bad, wrapMBIDs)
		}
	}

	// 5. Timeline phase fallbacks & inferTimelineChannel.
	for _, tc := range []struct{ proto, rk string }{
		{"modbus", ""},
		{"", "modbus_decoy"},
	} {
		if ph, tac := resolveTimelinePhase(nil, tc.proto, tc.rk, "", ""); ph != "collection" || tac != "Collection" {
			t.Fatalf("resolveTimelinePhase(proto=%q, rk=%q)=(%q,%q), want collection / Collection", tc.proto, tc.rk, ph, tac)
		}
	}
	if ch := inferTimelineChannel("modbus_decoy", "/modbus/write", "modbus"); ch != "modbus" {
		t.Fatalf("inferTimelineChannel(modbus)=%q, want modbus", ch)
	}

	// 6. End-to-End Store.RecordModbusProbe + HTTP Ch42 redemption -> BuildTimelineFromSnapshot.
	_, s, now := newTestConsole(t)
	var envRawTok string
	outEnv, err := s.Execute(engine.RequestMeta{
		IP:        "198.51.100.205",
		UserAgent: "ot-recon/1.0",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure("/.env")
		envRawTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "modbus", 0)
		return engine.ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("MODBUS_PLC_ENDPOINT=plc.helios-ops.internal:502\n")}
	})
	if err != nil {
		t.Fatal(err)
	}
	claims, fmtName, lag, ok := scene.VerifyAnyTokenWindow(s.EpochWindow(), envRawTok)
	if !ok {
		t.Fatal("failed to verify envRawTok")
	}
	*now = now.Add(300 * time.Millisecond)
	mbRawTok, mbTokID, ok := s.MintDataDecoyToken(outEnv.CampaignID, "203.0.113.206", scene.ChannelModbus, 1)
	if !ok {
		t.Fatal("failed to mint ChannelModbus token")
	}
	_, err = s.RecordModbusProbe(engine.ModbusProbe{
		RemoteIP:       "203.0.113.206",
		UnitIDs:        []uint8{1},
		FunctionCodes:  []string{"READ_HOLDING_REGISTERS", "WRITE_MULTIPLE_REGISTERS"},
		CommandCount:   2,
		ReadTargets:    []string{"hr:400+48"},
		WriteTargets:   []string{"wregs:400+24"},
		WriteAttempted: true,
		TokenIssued:    mbTokID,
		IssuedTokens:   []engine.ModbusIssuedToken{{TokenID: mbTokID, Channel: scene.ChannelModbus, Depth: 1}},
		TokenRedeemed:  true,
		TokenFormat:    fmtName,
		TokenEpochLag:  lag,
		RedeemedClaims: claims,
		BytesWritten:   240,
	})
	if err != nil {
		t.Fatal(err)
	}
	*now = now.Add(300 * time.Millisecond)
	_, err = s.Execute(engine.RequestMeta{
		IP:             "192.0.2.207",
		UserAgent:      "ot-pivot/1.0",
		Method:         "POST",
		Path:           "/api/v1/auth/exchange",
		PresentedToken: mbRawTok,
	}, func(tx *engine.Tx) engine.ActionResult {
		tx.AdvanceDepth("auth_exchange", "plc-maint")
		return engine.ActionResult{Status: 200, RouteKind: "auth_exchange", Body: []byte(`{"ok":true}`)}
	})
	if err != nil {
		t.Fatal(err)
	}

	tl := BuildTimelineFromSnapshot(s.Snapshot(), TimelineOptions{CampaignID: outEnv.CampaignID})
	var foundModbus bool
	for _, ev := range tl.Events {
		if ev.Protocol == "modbus" {
			foundModbus = true
			if ev.Phase != "collection" || ev.Tactic != "Collection" {
				t.Fatalf("Modbus timeline phase=(%q,%q), want collection / Collection (mitre=%v)", ev.Phase, ev.Tactic, ev.MITREIDs)
			}
			mitreJoined := strings.Join(ev.MITREIDs, ",")
			for _, want := range []string{"T1213", "T1190", "T1078"} {
				if !strings.Contains(mitreJoined, want) {
					t.Errorf("Modbus timeline MITREIDs=%v missing %s", ev.MITREIDs, want)
				}
			}
			for _, bad := range []string{"T1530", "T1610", "T1021.004", "T1048.003", "T1071.003", "T1087.002", "T1555.006"} {
				if strings.Contains(mitreJoined, bad) {
					t.Errorf("Modbus timeline MITREIDs=%v unexpectedly contains %s", ev.MITREIDs, bad)
				}
			}
		}
	}
	if !foundModbus {
		t.Fatalf("timeline missing modbus event: %+v", tl.Events)
	}

	var foundModbusLineage bool
	for _, lin := range tl.TokenLineages {
		if lin.TokenID == mbTokID && lin.Channel == "modbus" && lin.CrossWorker && lin.CrossProtocol {
			foundModbusLineage = true
		}
	}
	if !foundModbusLineage {
		t.Fatalf("expected cross-worker cross-protocol lineage for ChannelModbus token %s, got %+v", mbTokID, tl.TokenLineages)
	}
}
