package siem

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

func sampleSignalEvent() Event {
	return Event{
		RecordType:     "signal",
		EventID:        "sig-camp42-7",
		Timestamp:      time.Date(2026, 12, 31, 12, 34, 56, 789000000, time.UTC),
		Host:           "ouroboros-prod-01",
		CampaignID:     "camp-42",
		WorkerID:       "worker-alpha",
		SourceIP:       "198.51.100.77",
		UserAgent:      "curl/8.7.1",
		Method:         "POST",
		Path:           "/api/v1/secrets",
		Query:          "env=prod&format=raw",
		VHost:          "vault.internal.example",
		JA4:            "t13d1516h2_8daaf6152771_b0da82dd1658",
		Protocol:       "https",
		RouteKind:      "honey_secret_api",
		Rule:           "honeytoken_redeemed",
		Severity:       "critical",
		ConfidenceTier: "L3",
		Depth:          3,
		Status:         200,
		LatencyMS:      17,
		Bytes:          512,
		HoneyTokenID:   "ht-9901",
		TokenAction:    "redeemed",
		ResourceID:     "res-01",
		Summary:        "Adversary redeemed honeytoken ht-9901 across worker-alpha",
		MITREIDs:       []string{"T1078", "T1552.001"},
		Signals:        []string{"honeytoken_redeemed", "stateful_chain_pivot"},
	}
}

// splitCEFHeader splits a CEF line on the first 7 unescaped pipe delimiters.
func splitCEFHeader(line []byte) (fields [7]string, ext string, ok bool) {
	s := string(line)
	fieldIdx := 0
	start := 0
	backslashes := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' {
			backslashes++
			continue
		}
		if c == '|' && backslashes%2 == 0 {
			fields[fieldIdx] = s[start:i]
			fieldIdx++
			start = i + 1
			if fieldIdx == 7 {
				return fields, s[start:], true
			}
		}
		backslashes = 0
	}
	return fields, "", false
}

func assertWireSafeSingleLine(t *testing.T, format string, b []byte) {
	t.Helper()
	if len(b) == 0 {
		t.Fatalf("%s: empty output", format)
	}
	if b[len(b)-1] == '\n' {
		t.Fatalf("%s: output must not have trailing newline: %q", format, string(b))
	}
	if bytes.IndexByte(b, '\r') >= 0 {
		t.Fatalf("%s: output contains raw CR byte: %q", format, string(b))
	}
	if bytes.IndexByte(b, '\n') >= 0 {
		t.Fatalf("%s: output contains raw LF byte: %q", format, string(b))
	}
	if bytes.IndexByte(b, 0) >= 0 {
		t.Fatalf("%s: output contains raw NUL byte", format)
	}
	if !utf8.Valid(b) {
		t.Fatalf("%s: output is not valid UTF-8", format)
	}
}

func TestNormalizeAndValidateFormat(t *testing.T) {
	if got := NormalizeFormat("  SPLUNK-HEC \t"); got != FormatSplunkHEC {
		t.Fatalf("NormalizeFormat = %q, want %q", got, FormatSplunkHEC)
	}
	if got := NormalizeFormat("  "); got != FormatNone {
		t.Fatalf("NormalizeFormat blank = %q, want empty", got)
	}

	valid := []string{"cef", "CEF", " syslog ", "splunk-hec", "SPLUNK-HEC", "ecs", "ECS"}
	for _, f := range valid {
		if err := ValidateFormat(f); err != nil {
			t.Fatalf("ValidateFormat(%q) unexpected error: %v", f, err)
		}
	}

	invalid := []string{"", "   ", "jsonl", "ocsf", "splunk", "xml", "cef\n"}
	for _, f := range invalid {
		err := ValidateFormat(f)
		if !errors.Is(err, ErrInvalidFormat) {
			t.Fatalf("ValidateFormat(%q) err = %v, want ErrInvalidFormat", f, err)
		}
	}
}

func TestValidateAndRedactTargetURL(t *testing.T) {
	validTargets := []string{
		"udp://127.0.0.1:514",
		"udp://[::1]:5514",
		"tcp://syslog.local:6514",
		"tls://collector.internal:6514",
		"http://127.0.0.1:8088/services/collector/event",
		"https://splunk.local:8088/services/collector/event?channel=1234",
		"https://elastic.local/_doc",
		"https://[::1]/ingest",
		"https://[::1]:9200/ingest",
		"file:///tmp/ouroboros-siem.log",
		"file://localhost/tmp/ouroboros-siem.log",
	}
	for _, raw := range validTargets {
		if err := ValidateTargetURL(raw); err != nil {
			t.Fatalf("ValidateTargetURL(%q) unexpected error: %v", raw, err)
		}
	}

	invalidTargets := []string{
		"",
		"   ",
		"udp://127.0.0.1:514\r\n",
		"https://user:supersecret@example.com/path\x00",
		"ftp://example.com:21/file",
		"unix:///var/run/siem.sock",
		"mailto:secops@example.com",
		"udp://127.0.0.1",
		"tcp://127.0.0.1:0",
		"tcp://127.0.0.1:70000",
		"tcp://127.0.0.1:abc",
		"tcp://:514",
		"tls://127.0.0.1:6514/unexpected-path",
		"http:///missing-host",
		"http://[]/missing",
		"https://example.com:99999/hec",
		"file://",
		"file:///",
		"file:///tmp/dir/",
		"file://remote-host/tmp/out.log",
		"file://user:secret@localhost/tmp/out.log",
		"file:///tmp/../etc/passwd",
		"://bad-url?token=leakme",
	}
	for _, raw := range invalidTargets {
		err := ValidateTargetURL(raw)
		if !errors.Is(err, ErrInvalidTarget) {
			t.Fatalf("ValidateTargetURL(%q) err = %v, want ErrInvalidTarget", raw, err)
		}
		if strings.Contains(err.Error(), "supersecret") || strings.Contains(err.Error(), "leakme") || strings.Contains(err.Error(), "secret") {
			t.Fatalf("ValidateTargetURL leaked secret in error: %v", err)
		}
	}

	redactCases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"https://user:supersecret@splunk.local:8088/services/collector/event?token=tok123#frag", "https://splunk.local:8088/services/collector/event"},
		{"HTTP://admin:pw@127.0.0.1:9200/idx/_doc?api_key=abc", "http://127.0.0.1:9200/idx/_doc"},
		{"tcp://127.0.0.1:1514", "tcp://127.0.0.1:1514"},
		{"tls://user:pw@127.0.0.1:6514?x=1#y", "tls://127.0.0.1:6514"},
		{"file:///var/log/ouroboros.log?token=abc#frag", "file:///var/log/ouroboros.log"},
		{"https://user:pw@bad\nhost?token=abc", "[redacted-invalid-url]"},
		{"://broken?token=abc", "[redacted-invalid-url]"},
		{"mailto:secret@example.com", "[redacted-invalid-url]"},
	}
	for _, tc := range redactCases {
		got := RedactTargetURL(tc.in)
		if got != tc.want {
			t.Fatalf("RedactTargetURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if strings.Contains(got, "supersecret") || strings.Contains(got, "tok123") || strings.Contains(got, "api_key") || strings.Contains(got, "frag") {
			t.Fatalf("RedactTargetURL(%q) leaked sensitive component: %q", tc.in, got)
		}
	}
}

func TestLoadTokenFileSecurity(t *testing.T) {
	dir := t.TempDir()

	writeToken := func(name string, content []byte, perm os.FileMode) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, content, perm); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(p, perm); err != nil {
				t.Fatal(err)
			}
		}
		return p
	}

	// Valid 0600 & 0400 with optional single newline.
	p1 := writeToken("valid-lf.tok", []byte("splunk-hec-token-0123456789\n"), 0600)
	tok, err := LoadTokenFile(p1)
	if err != nil {
		t.Fatalf("LoadTokenFile valid-lf failed: %v", err)
	}
	if string(tok) != "splunk-hec-token-0123456789" {
		t.Fatalf("got token %q", string(tok))
	}

	p2 := writeToken("valid-crlf.tok", []byte("\r\nelastic-bearer-XYZ_99!\r\n"), 0400)
	tok2, err := LoadTokenFile(p2)
	if err != nil {
		t.Fatalf("LoadTokenFile valid-crlf failed: %v", err)
	}
	if string(tok2) != "elastic-bearer-XYZ_99!" {
		t.Fatalf("got token %q", string(tok2))
	}

	p3 := writeToken("valid-max.tok", bytes.Repeat([]byte("A"), MaxTokenBytes), 0600)
	tok3, err := LoadTokenFile(p3)
	if err != nil || len(tok3) != MaxTokenBytes {
		t.Fatalf("LoadTokenFile max length failed: len=%d err=%v", len(tok3), err)
	}

	// Empty path, non-existent, directory.
	for _, badPath := range []string{"", "   ", filepath.Join(dir, "missing.tok"), dir} {
		if _, err := LoadTokenFile(badPath); !errors.Is(err, ErrInvalidTokenFile) {
			t.Fatalf("LoadTokenFile(%q) err=%v, want ErrInvalidTokenFile", badPath, err)
		}
	}

	// Symlink rejection.
	symPath := filepath.Join(dir, "link.tok")
	if err := os.Symlink(p1, symPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, err := LoadTokenFile(symPath); !errors.Is(err, ErrInvalidTokenFile) {
		t.Fatalf("LoadTokenFile symlink err=%v, want ErrInvalidTokenFile", err)
	}

	// Overly permissive permissions rejected on non-Windows non-root.
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		for _, perm := range []os.FileMode{0644, 0640, 0604, 0700, 0666} {
			p := writeToken("perm-"+strconv.FormatUint(uint64(perm), 8)+".tok", []byte("valid-secret-token\n"), perm)
			if _, err := LoadTokenFile(p); !errors.Is(err, ErrInvalidTokenFile) {
				t.Fatalf("LoadTokenFile perm %#o err=%v, want ErrInvalidTokenFile", perm, err)
			}
		}
	}

	// Invalid contents (CRLF injection, space, tab, NUL, non-ASCII, double newline, empty, oversize).
	badContents := map[string][]byte{
		"empty":        []byte(""),
		"only-nl":      []byte("\n"),
		"double-nl":    []byte("secret-value-leakcheck\n\n"),
		"crlf-inject":  []byte("secret-value-leakcheck\r\nX-Evil: 1"),
		"space":        []byte("secret value leakcheck"),
		"tab":          []byte("secret\tvalue"),
		"nul":          []byte("secret\x00value"),
		"non-ascii":    []byte("secret-令牌"),
		"too-long-tok": bytes.Repeat([]byte("B"), MaxTokenBytes+1),
		"too-big-file": bytes.Repeat([]byte("C"), MaxTokenFileBytes+1),
	}
	for name, content := range badContents {
		p := writeToken("bad-"+name+".tok", content, 0600)
		_, err := LoadTokenFile(p)
		if !errors.Is(err, ErrInvalidTokenFile) {
			t.Fatalf("LoadTokenFile(%s) err=%v, want ErrInvalidTokenFile", name, err)
		}
		if strings.Contains(err.Error(), "secret-value-leakcheck") {
			t.Fatalf("LoadTokenFile(%s) leaked secret in error: %v", name, err)
		}
	}
}

func TestEncodeCEF(t *testing.T) {
	ev := sampleSignalEvent()
	opts := FormatOptions{ProductVer: Version}
	out := EncodeCEF(ev, opts)
	assertWireSafeSingleLine(t, "cef", out)

	// Determinism.
	if !bytes.Equal(out, EncodeCEF(ev, opts)) {
		t.Fatal("FormatCEF not deterministic")
	}

	fields, ext, ok := splitCEFHeader(out)
	if !ok {
		t.Fatalf("splitCEFHeader failed: %q", string(out))
	}
	if fields[0] != "CEF:0" || fields[1] != "Ouroboros" || fields[2] != "ActiveDefense" || fields[3] != Version {
		t.Fatalf("unexpected CEF header prefix: %+v", fields)
	}
	if fields[4] != "honeytoken_redeemed" || fields[6] != "10" {
		t.Fatalf("unexpected CEF sigID/sev: %+v", fields)
	}

	// Verify exact extension key order.
	wantOrder := []string{
		"rt=1798720496789",
		"cat=honey_secret_api",
		"src=198.51.100.77",
		"requestMethod=POST",
		"request=/api/v1/secrets?env\\=prod&format\\=raw",
		"requestClientApplication=curl/8.7.1",
		"act=redeemed",
		"cs1=camp-42",
		"cs1Label=CampaignID",
		"cs2=worker-alpha",
		"cs2Label=WorkerID",
		"cs3=ht-9901",
		"cs3Label=HoneyTokenID",
		"cs4=T1078,T1552.001",
		"cs4Label=MITRE",
		"cs5=t13d1516h2_8daaf6152771_b0da82dd1658",
		"cs5Label=JA4",
		"cs6=https",
		"cs6Label=Protocol",
		"cn1=3",
		"cn1Label=CausalDepth",
		"cn2=200",
		"cn2Label=HTTPStatus",
		"dhost=vault.internal.example",
		"externalId=sig-camp42-7",
		"msg=Adversary redeemed honeytoken ht-9901 across worker-alpha",
	}
	lastPos := -1
	for _, tok := range wantOrder {
		idx := strings.Index(ext, tok)
		if idx <= lastPos {
			t.Fatalf("CEF extension %q missing or out of order (idx=%d, last=%d) in %q", tok, idx, lastPos, ext)
		}
		lastPos = idx
	}

	// Severity mapping table.
	sevCases := map[string]string{
		"info":     "1",
		"":         "1",
		"unknown":  "1",
		"low":      "3",
		"medium":   "5",
		"high":     "8",
		"critical": "10",
	}
	for sev, wantNum := range sevCases {
		e := Event{Severity: sev}
		f, ext2, ok := splitCEFHeader(EncodeCEF(e, FormatOptions{}))
		if !ok || f[6] != wantNum {
			t.Fatalf("sev=%q -> header=%+v (ok=%v), want %s", sev, f, ok, wantNum)
		}
		if !strings.HasPrefix(ext2, "rt=0 ") {
			t.Fatalf("zero timestamp should format as rt=0, got %q", ext2)
		}
	}

	// Injection resistance: pipes, trailing backslashes, equals, CRLF, NUL, invalid UTF-8.
	evil := Event{
		RecordType: "signal",
		Rule:       "rule|pipe\\trail\\",
		RouteKind:  "route|kind\r\n\x00",
		Severity:   "high",
		SourceIP:   "198.51.100.1",
		Path:       "/a=b\\c\r\nd\x00",
		Summary:    "inject=1\\2\r\nfakeKey=val\x00" + string([]byte{0xff, 0xfe}),
	}
	evilOut := EncodeCEF(evil, FormatOptions{ProductVer: "v7.3.0|evil\\"})
	assertWireSafeSingleLine(t, "cef-evil", evilOut)
	ef, eext, eok := splitCEFHeader(evilOut)
	if !eok {
		t.Fatalf("evil CEF header failed split: %q", string(evilOut))
	}
	if ef[3] != `v7.3.0\|evil\\` || ef[4] != `rule\|pipe\\trail\\` || ef[6] != "8" {
		t.Fatalf("unexpected escaped CEF header fields: %+v", ef)
	}
	if !strings.HasPrefix(eext, "rt=0 ") {
		t.Fatalf("CEF extension shifted after header escaping: %q", eext)
	}
	if !strings.Contains(eext, `msg=inject\=1\\2\r\nfakeKey\=val`) {
		t.Fatalf("CEF extension did not escape =, \\, CR, LF properly: %q", eext)
	}
}

func TestFormatSyslog5424AndFraming(t *testing.T) {
	ev := sampleSignalEvent()
	opts := FormatOptions{PID: "4242"}
	out := EncodeSyslog5424(ev, opts)
	assertWireSafeSingleLine(t, "syslog", out)

	if len(out) > DefaultSyslogMaxBytes {
		t.Fatalf("syslog length %d > %d", len(out), DefaultSyslogMaxBytes)
	}
	s := string(out)
	if !strings.HasPrefix(s, "<130>1 2026-12-31T12:34:56.789Z ouroboros-prod-01 ouroboros 4242 honeytoken_redeemed [ouroboros@32473 ") {
		t.Fatalf("unexpected syslog prefix: %q", s)
	}
	if !strings.Contains(s, `campaign_id="camp-42"`) || !strings.Contains(s, `mitre="T1078,T1552.001"`) {
		t.Fatalf("missing expected SD-PARAMs: %q", s)
	}

	// All 5 PRI values.
	priCases := map[string]string{
		"critical": "<130>1 ",
		"high":     "<131>1 ",
		"medium":   "<132>1 ",
		"low":      "<133>1 ",
		"info":     "<134>1 ",
		"":         "<134>1 ",
	}
	for sev, wantPrefix := range priCases {
		got := string(EncodeSyslog5424(Event{Severity: sev}, FormatOptions{}))
		if !strings.HasPrefix(got, wantPrefix) {
			t.Fatalf("sev=%q syslog=%q, want prefix %q", sev, got, wantPrefix)
		}
	}

	// Injection & PRINTUSASCII header sanitization + 16 KiB multi-byte UTF-8 truncation.
	longUTF8 := strings.Repeat("攻击🔥", 3000) // ~21 KiB of multi-byte UTF-8
	evil := Event{
		RecordType: "signal",
		Host:       "bad host\r\n\x00名前",
		Rule:       "rule_with_very_long_name_exceeding_32_bytes_limit_1234567890",
		Path:       `"/evil"] [injected@1 k="v\` + "\r\n\x00" + strings.Repeat("中", 1000),
		CampaignID: strings.Repeat(`\"]`, 200),
		Summary:    "prefix\r\n\x00" + longUTF8,
	}
	evilOut := EncodeSyslog5424(evil, FormatOptions{PID: " \r\n\x00"})
	assertWireSafeSingleLine(t, "syslog-evil", evilOut)
	if len(evilOut) > DefaultSyslogMaxBytes {
		t.Fatalf("oversized syslog not truncated: %d > %d", len(evilOut), DefaultSyslogMaxBytes)
	}
	parts := strings.SplitN(string(evilOut), " ", 7)
	if len(parts) < 7 {
		t.Fatalf("unexpected syslog structure: %q", string(evilOut))
	}
	hostTok, appTok, pidTok, msgIDTok := parts[2], parts[3], parts[4], parts[5]
	if appTok != "ouroboros" || pidTok != "-" || len(msgIDTok) != 32 {
		t.Fatalf("unexpected header tokens host=%q app=%q pid=%q msgid=%q (len=%d)", hostTok, appTok, pidTok, msgIDTok, len(msgIDTok))
	}
	for _, tok := range []string{hostTok, appTok, pidTok, msgIDTok} {
		for i := 0; i < len(tok); i++ {
			if tok[i] < 0x21 || tok[i] > 0x7e {
				t.Fatalf("syslog header token %q contains non-PRINTUSASCII byte %#x", tok, tok[i])
			}
		}
	}
	if !strings.Contains(string(evilOut), `path="\"/evil\"\] [injected@1 k=\"v\\`) {
		t.Fatalf("SD-PARAM did not escape \\, \", ]: %q", string(evilOut[:min(400, len(evilOut))]))
	}

	// RFC 6587 octet counting framing.
	framed := FrameSyslogOctetCount(out)
	wantPrefix := strconv.Itoa(len(out)) + " "
	if !strings.HasPrefix(string(framed), wantPrefix) || !bytes.Equal(framed[len(wantPrefix):], out) {
		t.Fatalf("FrameSyslogOctetCount mismatch: prefix=%q len=%d", string(framed[:len(wantPrefix)]), len(framed))
	}
}

func TestFormatSplunkHECAndElasticECS(t *testing.T) {
	ev := sampleSignalEvent()
	ev.Summary = "alert <script>&\"test\"\r\n\x00"
	opts := FormatOptions{
		Index:      "ouroboros_secops",
		Source:     "ouroboros-core",
		SourceType: "ouroboros:signal",
	}

	// Splunk HEC.
	hecBytes := EncodeSplunkHEC(ev, opts)
	assertWireSafeSingleLine(t, "splunk-hec", hecBytes)
	if strings.Contains(string(hecBytes), `\u003c`) || strings.Contains(string(hecBytes), `\u0026`) {
		t.Fatalf("Splunk HEC should use SetEscapeHTML(false): %s", string(hecBytes))
	}
	var hec map[string]any
	if err := json.Unmarshal(hecBytes, &hec); err != nil {
		t.Fatalf("Splunk HEC invalid JSON: %v", err)
	}
	if hec["host"] != "ouroboros-prod-01" || hec["source"] != "ouroboros-core" ||
		hec["sourcetype"] != "ouroboros:signal" || hec["index"] != "ouroboros_secops" {
		t.Fatalf("unexpected Splunk HEC envelope: %+v", hec)
	}
	if gotTime, ok := hec["time"].(float64); !ok || gotTime < 1798720496.78 || gotTime > 1798720496.80 {
		t.Fatalf("unexpected Splunk HEC time: %#v", hec["time"])
	}
	// Index omitted when empty.
	hecNoIdx := EncodeSplunkHEC(Event{}, FormatOptions{})
	var hecEmpty map[string]any
	if err := json.Unmarshal(hecNoIdx, &hecEmpty); err != nil {
		t.Fatalf("Splunk HEC empty invalid JSON: %v", err)
	}
	if _, exists := hecEmpty["index"]; exists {
		t.Fatalf("expected index to be omitted when empty: %s", string(hecNoIdx))
	}

	// Elastic ECS 8.11.0.
	ecsBytes := EncodeElasticECS(ev, opts)
	assertWireSafeSingleLine(t, "ecs", ecsBytes)
	if !strings.Contains(string(ecsBytes), `"framework":"MITRE ATT&CK"`) {
		t.Fatalf("ECS should preserve literal '&' in MITRE ATT&CK via SetEscapeHTML(false): %s", string(ecsBytes))
	}
	var ecs map[string]any
	if err := json.Unmarshal(ecsBytes, &ecs); err != nil {
		t.Fatalf("ECS invalid JSON: %v", err)
	}
	if ecs["@timestamp"] != "2026-12-31T12:34:56.789Z" {
		t.Fatalf("unexpected @timestamp: %v", ecs["@timestamp"])
	}
	ecsMetaObj := ecs["ecs"].(map[string]any)
	if ecsMetaObj["version"] != ECSVersion {
		t.Fatalf("ecs.version = %v, want %s", ecsMetaObj["version"], ECSVersion)
	}
	evObj := ecs["event"].(map[string]any)
	for _, reqField := range []string{"id", "kind", "category", "type", "action", "severity", "outcome", "module", "dataset"} {
		if _, ok := evObj[reqField]; !ok {
			t.Fatalf("ECS missing required event.%s field: %+v", reqField, evObj)
		}
	}
	if evObj["kind"] != "alert" || evObj["module"] != "ouroboros" || evObj["outcome"] != "success" {
		t.Fatalf("unexpected ECS event fields: %+v", evObj)
	}
	if ecs["source"].(map[string]any)["ip"] != "198.51.100.77" {
		t.Fatalf("unexpected ECS source: %+v", ecs["source"])
	}
	if ecs["user_agent"].(map[string]any)["original"] != "curl/8.7.1" {
		t.Fatalf("unexpected ECS user_agent: %+v", ecs["user_agent"])
	}
	if ecs["network"].(map[string]any)["protocol"] != "https" {
		t.Fatalf("unexpected ECS network: %+v", ecs["network"])
	}

	// Minimal event: optional objects omitted, status>=400 -> outcome=failure, kind=event.
	minECSBytes := EncodeElasticECS(Event{RecordType: "event", Status: 403}, FormatOptions{})
	var minECS map[string]any
	if err := json.Unmarshal(minECSBytes, &minECS); err != nil {
		t.Fatalf("minimal ECS invalid JSON: %v", err)
	}
	if minECS["event"].(map[string]any)["kind"] != "event" || minECS["event"].(map[string]any)["outcome"] != "failure" {
		t.Fatalf("unexpected minimal ECS event: %+v", minECS["event"])
	}
	for _, optField := range []string{"source", "url", "user_agent", "network", "threat"} {
		if _, exists := minECS[optField]; exists {
			t.Fatalf("expected optional ECS object %q to be omitted: %s", optField, string(minECSBytes))
		}
	}
}

func TestFormatEventAndFormatBatch(t *testing.T) {
	ev := sampleSignalEvent()
	for _, f := range []string{FormatCEF, FormatSyslog, FormatSplunkHEC, FormatECS} {
		single, err := FormatEvent(f, ev, FormatOptions{})
		if err != nil {
			t.Fatalf("FormatEvent(%q) failed: %v", f, err)
		}
		assertWireSafeSingleLine(t, f, single)

		batch, err := FormatBatch(f, []Event{ev, {}}, FormatOptions{})
		if err != nil {
			t.Fatalf("FormatBatch(%q) failed: %v", f, err)
		}
		lines := strings.Split(strings.TrimSuffix(string(batch), "\n"), "\n")
		if len(lines) != 2 || !bytes.Equal([]byte(lines[0]), single) {
			t.Fatalf("FormatBatch(%q) unexpected lines count=%d", f, len(lines))
		}

		emptyBatch, err := FormatBatch(f, nil, FormatOptions{})
		if err != nil || len(emptyBatch) != 0 {
			t.Fatalf("FormatBatch(%q, nil) = (%q, %v), want empty nil", f, string(emptyBatch), err)
		}
	}

	if _, err := FormatEvent("invalid", ev, FormatOptions{}); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("FormatEvent invalid err=%v, want ErrInvalidFormat", err)
	}
	if _, err := FormatBatch("invalid", nil, FormatOptions{}); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("FormatBatch invalid err=%v, want ErrInvalidFormat", err)
	}
}

func TestDispatcherUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()

	received := make(chan string, 8)
	go func() {
		buf := make([]byte, 16384)
		for {
			_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			received <- string(buf[:n])
		}
	}()

	d, err := NewDispatcher(Config{
		Format:    FormatCEF,
		TargetURL: "udp://" + pc.LocalAddr().String(),
		Host:      "udp-node",
	})
	if err != nil {
		t.Fatalf("NewDispatcher UDP: %v", err)
	}
	ev := sampleSignalEvent()
	if !d.Enqueue(ev) {
		t.Fatal("Enqueue failed")
	}
	if err := d.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}

	select {
	case msg := <-received:
		if !strings.HasPrefix(msg, "CEF:0|Ouroboros|ActiveDefense|v7.3.0|") {
			t.Fatalf("unexpected UDP payload: %q", msg)
		}
		assertWireSafeSingleLine(t, "udp-cef", []byte(msg))
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for UDP datagram")
	}

	st := d.Stats()
	if !st.Enabled || st.Format != FormatCEF || st.Delivered != 1 || st.Dropped != 0 || st.Errors != 0 {
		t.Fatalf("unexpected UDP stats: %+v", st)
	}
}

func TestDispatcherTCPAndReconnect(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen TCP: %v", err)
	}
	defer ln.Close()

	var connCount atomic.Int32
	msgs := make(chan string, 16)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			cid := connCount.Add(1)
			r := bufio.NewReader(conn)
			for {
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				// Parse RFC 6587 octet-counted frame: "<len> <payload>"
				lenStr, err := r.ReadString(' ')
				if err != nil {
					_ = conn.Close()
					break
				}
				n, err := strconv.Atoi(strings.TrimSpace(lenStr))
				if err != nil || n <= 0 || n > DefaultSyslogMaxBytes {
					_ = conn.Close()
					break
				}
				payload := make([]byte, n)
				if _, err := io.ReadFull(r, payload); err != nil {
					_ = conn.Close()
					break
				}
				msgs <- string(payload)
				if cid == 1 {
					// Force disconnect after first frame to exercise automatic reconnect.
					_ = conn.Close()
					break
				}
			}
		}
	}()

	d, err := NewDispatcher(Config{
		Format:    FormatSyslog,
		TargetURL: "tcp://" + ln.Addr().String(),
		QueueSize: 8, // should clamp to 16
	})
	if err != nil {
		t.Fatalf("NewDispatcher TCP: %v", err)
	}
	if d.Stats().QueueCapacity != 16 {
		t.Fatalf("QueueCapacity = %d, want clamped 16", d.Stats().QueueCapacity)
	}

	ev1 := sampleSignalEvent()
	ev1.EventID = "tcp-1"
	d.Enqueue(ev1)
	select {
	case m := <-msgs:
		if !strings.Contains(m, `event_id="tcp-1"`) {
			t.Fatalf("unexpected first TCP syslog message: %q", m)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for first TCP message")
	}

	// Give the peer FIN/RST a brief moment to propagate, then send multiple events so reconnect triggers cleanly.
	time.Sleep(30 * time.Millisecond)
	for i := 2; i <= 5; i++ {
		ev := sampleSignalEvent()
		ev.EventID = "tcp-" + strconv.Itoa(i)
		d.Enqueue(ev)
		time.Sleep(15 * time.Millisecond)
	}

	if err := d.Close(context.Background()); err != nil {
		t.Fatalf("Close TCP: %v", err)
	}

	deadline := time.After(2 * time.Second)
	gotReconnect := false
	for !gotReconnect {
		select {
		case m := <-msgs:
			if strings.Contains(m, `event_id="tcp-5"`) {
				gotReconnect = true
			}
		case <-deadline:
			t.Fatalf("did not receive post-reconnect message; connCount=%d stats=%+v", connCount.Load(), d.Stats())
		}
	}
	if connCount.Load() < 2 {
		t.Fatalf("expected >= 2 TCP connections (reconnect), got %d", connCount.Load())
	}
}

func generateSelfSignedLoopbackCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        cert,
	}, pool
}

func TestDispatcherTLSStream(t *testing.T) {
	serverCert, rootPool := generateSelfSignedLoopbackCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer ln.Close()

	gotLine := make(chan string, 4)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		sc := bufio.NewScanner(conn)
		for sc.Scan() {
			gotLine <- sc.Text()
		}
	}()

	d, err := NewDispatcher(Config{
		Format:    FormatCEF,
		TargetURL: "tls://" + ln.Addr().String(),
		TLSConfig: &tls.Config{RootCAs: rootPool},
	})
	if err != nil {
		t.Fatalf("NewDispatcher TLS: %v", err)
	}
	d.Enqueue(sampleSignalEvent())
	if err := d.Close(context.Background()); err != nil {
		t.Fatalf("Close TLS: %v", err)
	}

	select {
	case line := <-gotLine:
		if !strings.HasPrefix(line, "CEF:0|Ouroboros|ActiveDefense|v7.3.0|") {
			t.Fatalf("unexpected TLS CEF line: %q", line)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for TLS CEF payload")
	}
	if d.Stats().Delivered != 1 {
		t.Fatalf("unexpected TLS stats: %+v", d.Stats())
	}
}

func TestDispatcherHTTPAndHTTPSAuthAndRedaction(t *testing.T) {
	// 1. Splunk HEC over HTTP -> Authorization: Splunk <token>, redacted stats, token deep-copy + clear().
	var splunkAuth atomic.Value
	var splunkCT atomic.Value
	var splunkBody atomic.Value
	splunkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		splunkAuth.Store(r.Header.Get("Authorization"))
		splunkCT.Store(r.Header.Get("Content-Type"))
		body, _ := io.ReadAll(r.Body)
		splunkBody.Store(string(body))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"text":"Success","code":0}`))
	}))
	defer splunkSrv.Close()

	tokBuf := []byte("splunk-secret-98765")
	rawURLWithSecret := strings.Replace(splunkSrv.URL, "http://", "http://ops:myurlpass@", 1) + "/services/collector/event?token=querysecret#frag"
	dSplunk, err := NewDispatcher(Config{
		Format:    FormatSplunkHEC,
		TargetURL: rawURLWithSecret,
		Token:     tokBuf,
		Index:     "secops",
		QueueSize: 99999, // clamps to 16384
	})
	if err != nil {
		t.Fatalf("NewDispatcher Splunk: %v", err)
	}
	// Mutate caller's token buffer immediately to verify deep-copy isolation.
	copy(tokBuf, []byte("XXXXXXXXXXXXXXXXXXX"))

	stBefore := dSplunk.Stats()
	if stBefore.QueueCapacity != 16384 {
		t.Fatalf("QueueCapacity = %d, want clamped 16384", stBefore.QueueCapacity)
	}
	if strings.Contains(stBefore.TargetRedacted, "myurlpass") ||
		strings.Contains(stBefore.TargetRedacted, "querysecret") ||
		strings.Contains(stBefore.TargetRedacted, "frag") {
		t.Fatalf("Stats.TargetRedacted leaked secret: %q", stBefore.TargetRedacted)
	}

	// Keep a reference to internal slice backing array to verify clear() on Close.
	internalTokenRef := dSplunk.token
	if len(internalTokenRef) == 0 {
		t.Fatal("expected internal token copy to be populated")
	}

	// Zero timestamp on live Enqueue should be filled with time.Now().UTC().
	evLive := Event{RecordType: "event", RouteKind: "recon_env", Method: "GET", Path: "/.env", Status: 200}
	if !dSplunk.Enqueue(evLive) {
		t.Fatal("Enqueue Splunk failed")
	}
	if err := dSplunk.Close(context.Background()); err != nil {
		t.Fatalf("Close Splunk: %v", err)
	}

	if gotAuth, _ := splunkAuth.Load().(string); gotAuth != "Splunk splunk-secret-98765" {
		t.Fatalf("Splunk Authorization = %q, want %q", gotAuth, "Splunk splunk-secret-98765")
	}
	if gotCT, _ := splunkCT.Load().(string); gotCT != "application/json" {
		t.Fatalf("Splunk Content-Type = %q", gotCT)
	}
	var parsedSplunk map[string]any
	if err := json.Unmarshal([]byte(splunkBody.Load().(string)), &parsedSplunk); err != nil {
		t.Fatalf("Splunk body invalid JSON: %v", err)
	}
	if parsedSplunk["index"] != "secops" {
		t.Fatalf("Splunk index = %v", parsedSplunk["index"])
	}
	if tm, _ := parsedSplunk["time"].(float64); tm < 1700000000 {
		t.Fatalf("live Enqueue did not populate current UTC timestamp: time=%v", tm)
	}
	// Verify internal token slice was zeroed via clear().
	for i, b := range internalTokenRef {
		if b != 0 {
			t.Fatalf("internal token byte %d not cleared after Close: %#x", i, b)
		}
	}

	// 2. Elastic ECS over HTTPS -> Authorization: Bearer <token>, TLSConfig support.
	var ecsAuth atomic.Value
	var ecsBody atomic.Value
	ecsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ecsAuth.Store(r.Header.Get("Authorization"))
		body, _ := io.ReadAll(r.Body)
		ecsBody.Store(string(body))
		w.WriteHeader(http.StatusCreated)
	}))
	defer ecsSrv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(ecsSrv.Certificate())
	dECS, err := NewDispatcher(Config{
		Format:    FormatECS,
		TargetURL: ecsSrv.URL + "/ouroboros/_doc",
		Token:     []byte("elastic-bearer-tok"),
		TLSConfig: &tls.Config{RootCAs: pool},
	})
	if err != nil {
		t.Fatalf("NewDispatcher HTTPS ECS: %v", err)
	}
	dECS.Enqueue(sampleSignalEvent())
	if err := dECS.Close(context.Background()); err != nil {
		t.Fatalf("Close HTTPS ECS: %v", err)
	}
	if gotAuth, _ := ecsAuth.Load().(string); gotAuth != "Bearer elastic-bearer-tok" {
		t.Fatalf("ECS Authorization = %q, want Bearer token", gotAuth)
	}
	if !strings.Contains(ecsBody.Load().(string), `"version":"8.11.0"`) {
		t.Fatalf("ECS body missing 8.11.0: %s", ecsBody.Load().(string))
	}

	// 3. HTTP error (500 + large body) & redirect blocking (302).
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "http://127.0.0.1:1/steal-token", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write(bytes.Repeat([]byte("E"), 16384))
	}))
	defer errSrv.Close()

	for _, path := range []string{"/fail", "/redirect"} {
		dErr, err := NewDispatcher(Config{
			Format:    FormatECS,
			TargetURL: errSrv.URL + path + "?api_key=hidden",
			Token:     []byte("do-not-leak-token"),
		})
		if err != nil {
			t.Fatalf("NewDispatcher %s: %v", path, err)
		}
		dErr.Enqueue(sampleSignalEvent())
		if err := dErr.Close(context.Background()); err != nil {
			t.Fatalf("Close %s: %v", path, err)
		}
		if st := dErr.Stats(); st.Errors != 1 || st.Delivered != 0 {
			t.Fatalf("path %s expected 1 error / 0 delivered, got %+v", path, st)
		}
	}
}

func TestDispatcherFileHardeningAndAppend(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "siem-out.ndjson")
	targetURL := "file://" + filepath.ToSlash(outPath)

	d1, err := NewDispatcher(Config{
		Format:    FormatECS,
		TargetURL: targetURL,
	})
	if err != nil {
		t.Fatalf("NewDispatcher file #1: %v", err)
	}
	ev1 := sampleSignalEvent()
	ev1.EventID = "file-1"
	d1.Enqueue(ev1)
	if err := d1.Close(context.Background()); err != nil {
		t.Fatalf("Close file #1: %v", err)
	}

	// Verify 0600 permissions on non-Windows.
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0600 {
			t.Fatalf("file perm = %#o, want 0600", fi.Mode().Perm())
		}
		// Loosen permissions to verify reopen enforces 0600 again.
		if err := os.Chmod(outPath, 0644); err != nil {
			t.Fatal(err)
		}
	}

	// Reopen and append a second record.
	d2, err := NewDispatcher(Config{
		Format:    FormatECS,
		TargetURL: targetURL,
	})
	if err != nil {
		t.Fatalf("NewDispatcher file #2: %v", err)
	}
	ev2 := sampleSignalEvent()
	ev2.EventID = "file-2"
	d2.Enqueue(ev2)
	if err := d2.Close(context.Background()); err != nil {
		t.Fatalf("Close file #2: %v", err)
	}

	if runtime.GOOS != "windows" {
		fi, err := os.Stat(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0600 {
			t.Fatalf("reopened file perm = %#o, want 0600", fi.Mode().Perm())
		}
	}

	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "file-1") || !strings.Contains(lines[1], "file-2") {
		t.Fatalf("unexpected file append lines: %q", string(raw))
	}

	// Reject symlink target.
	symTarget := filepath.Join(dir, "symlink.ndjson")
	if err := os.Symlink(outPath, symTarget); err != nil {
		t.Fatal(err)
	}
	if _, err := NewDispatcher(Config{
		Format:    FormatECS,
		TargetURL: "file://" + filepath.ToSlash(symTarget),
	}); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("symlink file:// err=%v, want ErrInvalidTarget", err)
	}

	// Reject directory target.
	if _, err := NewDispatcher(Config{
		Format:    FormatECS,
		TargetURL: "file://" + filepath.ToSlash(dir),
	}); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("directory file:// err=%v, want ErrInvalidTarget", err)
	}
}

func TestDispatcherFailOpenQueueFullAndBoundedCloseTimeout(t *testing.T) {
	unblock := make(chan struct{})
	inFlight := make(chan struct{}, 1)
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case inFlight <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
			return
		case <-unblock:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer func() {
		close(unblock)
		slowSrv.Close()
	}()

	d, err := NewDispatcher(Config{
		Format:       FormatSplunkHEC,
		TargetURL:    slowSrv.URL,
		QueueSize:    16,
		WriteTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewDispatcher: %v", err)
	}

	// Wait until worker picks up the first event and enters the slow HTTP call.
	d.Enqueue(sampleSignalEvent())
	select {
	case <-inFlight:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not start HTTP call")
	}

	// Burst 100 events while worker is blocked: must never block, excess must be dropped.
	start := time.Now()
	accepted := 0
	for i := 0; i < 100; i++ {
		if d.Enqueue(sampleSignalEvent()) {
			accepted++
		}
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("Enqueue blocked unexpectedly for %v", elapsed)
	}
	if accepted > 16 {
		t.Fatalf("accepted %d events into cap-16 queue while worker stalled", accepted)
	}
	if st := d.Stats(); st.Dropped == 0 {
		t.Fatalf("expected non-zero Dropped count, got %+v", st)
	}

	// Close with a short deadline must cancel in-flight HTTP and return promptly.
	closeStart := time.Now()
	closeCtx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	err = d.Close(closeCtx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Close timeout err = %v, want DeadlineExceeded", err)
	}
	if elapsed := time.Since(closeStart); elapsed > time.Second {
		t.Fatalf("Close did not cancel in-flight I/O promptly: took %v", elapsed)
	}

	// Idempotent second Close returns nil and Enqueue after Close returns false without panic.
	if err := d.Close(context.Background()); err != nil {
		t.Fatalf("second Close err = %v, want nil", err)
	}
	if d.Enqueue(sampleSignalEvent()) {
		t.Fatal("Enqueue after Close returned true")
	}
}

func TestDispatcherConcurrencyNilSafetyAndNoGoroutineLeak(t *testing.T) {
	// Nil receiver safety.
	var nilDisp *Dispatcher
	if nilDisp.Enqueue(sampleSignalEvent()) {
		t.Fatal("nil Enqueue returned true")
	}
	if st := nilDisp.Stats(); st.Enabled {
		t.Fatalf("nil Stats returned Enabled=true: %+v", st)
	}
	if err := nilDisp.Close(nil); err != nil {
		t.Fatalf("nil Close returned err: %v", err)
	}

	// Invalid NewDispatcher configs.
	if _, err := NewDispatcher(Config{Format: "bad", TargetURL: "udp://127.0.0.1:514"}); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("bad format err=%v", err)
	}
	if _, err := NewDispatcher(Config{Format: FormatCEF, TargetURL: "ftp://127.0.0.1:21"}); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("bad target err=%v", err)
	}
	if _, err := NewDispatcher(Config{Format: FormatECS, TargetURL: "http://127.0.0.1:80", Token: []byte("bad\r\ntok")}); !errors.Is(err, ErrInvalidTokenFile) {
		t.Fatalf("bad token err=%v", err)
	}

	// Establish goroutine baseline.
	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	dir := t.TempDir()
	d, err := NewDispatcher(Config{
		Format:    FormatECS,
		TargetURL: "file://" + filepath.ToSlash(filepath.Join(dir, "stress.ndjson")),
		QueueSize: 64,
	})
	if err != nil {
		t.Fatalf("NewDispatcher stress: %v", err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ev := sampleSignalEvent()
			for i := 0; i < 40; i++ {
				ev.EventID = "g-" + strconv.Itoa(id) + "-" + strconv.Itoa(i)
				d.Enqueue(ev)
				// Mutate slices immediately after Enqueue to catch any missing deep-copy under -race.
				ev.MITREIDs[0] = "MUTATED"
				ev.Signals[0] = "MUTATED"
				_ = d.Stats()
			}
		}(g)
	}

	// Concurrently close from multiple goroutines mid-flight.
	time.Sleep(5 * time.Millisecond)
	var closeWG sync.WaitGroup
	for c := 0; c < 4; c++ {
		closeWG.Add(1)
		go func() {
			defer closeWG.Done()
			_ = d.Close(nil)
		}()
	}
	wg.Wait()
	closeWG.Wait()

	// Verify goroutine count returns to baseline (zero goroutine leak).
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= baseGoroutines+2 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("possible goroutine leak: baseline=%d current=%d", baseGoroutines, runtime.NumGoroutine())
}

func TestTransportEdgeCasesAndErrorRedaction(t *testing.T) {
	// Find an unused loopback port by opening and immediately closing a TCP listener.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := ln.Addr().String()
	_ = ln.Close()

	// 1. Stream transport unreachable dial + Send after Close returns ErrClosed + canceled ctx.
	uTCP, _ := parseAndValidateTargetURL("tcp://" + deadAddr)
	stx, err := newTransport(uTCP, "tcp://"+deadAddr, "tcp://"+deadAddr, FormatCEF, nil, nil, nil, 150*time.Millisecond, 150*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if err := stx.Send(context.Background(), []byte("CEF:0|a|b|c|d|e|1|rt=0")); err == nil {
		t.Fatal("expected dial error on closed TCP port")
	}
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := stx.Send(canceledCtx, []byte("x")); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	_ = stx.Close()
	if err := stx.Send(context.Background(), []byte("x")); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected ErrClosed on closed streamTransport, got %v", err)
	}

	// 2. UDP transport canceled ctx & closed error.
	uUDP, _ := parseAndValidateTargetURL("udp://" + deadAddr)
	utx, err := newTransport(uUDP, "udp://"+deadAddr, "udp://"+deadAddr, FormatSyslog, nil, nil, nil, 150*time.Millisecond, 150*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if err := utx.Send(canceledCtx, []byte("x")); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on udpTransport, got %v", err)
	}
	_ = utx.Close()
	if err := utx.Send(context.Background(), []byte("x")); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected ErrClosed on closed udpTransport, got %v", err)
	}

	// 3. HTTP transport unreachable error must redact userinfo/query/token, plus custom HTTPClient & closed check.
	rawSecretURL := "http://admin:supersecretpw@" + deadAddr + "/hec?token=querytok999#frag"
	uHTTP, err := parseAndValidateTargetURL(rawSecretURL)
	if err != nil {
		t.Fatal(err)
	}
	customClient := &http.Client{Timeout: 150 * time.Millisecond}
	htx, err := newTransport(uHTTP, rawSecretURL, RedactTargetURL(rawSecretURL), FormatSplunkHEC, []byte("hdrsecret777"), customClient, nil, 150*time.Millisecond, 150*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	err = htx.Send(context.Background(), []byte(`{"event":{}}`))
	if err == nil {
		t.Fatal("expected HTTP error on closed port")
	}
	for _, secret := range []string{"supersecretpw", "querytok999", "hdrsecret777", "frag"} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("httpTransport error leaked %q: %v", secret, err)
		}
	}
	if err := htx.Send(canceledCtx, []byte("{}")); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on httpTransport, got %v", err)
	}
	_ = htx.Close()
	if err := htx.Send(context.Background(), []byte("{}")); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected ErrClosed on closed httpTransport, got %v", err)
	}

	// 4. File transport canceled ctx & closed error.
	fPath := filepath.Join(t.TempDir(), "edge.log")
	uFile, err := parseAndValidateTargetURL("file://" + filepath.ToSlash(fPath))
	if err != nil {
		t.Fatal(err)
	}
	ftx, err := newTransport(uFile, "file://"+filepath.ToSlash(fPath), RedactTargetURL("file://"+filepath.ToSlash(fPath)), FormatCEF, nil, nil, nil, time.Second, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := ftx.Send(canceledCtx, []byte("x")); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on fileTransport, got %v", err)
	}
	_ = ftx.Close()
	if err := ftx.Send(context.Background(), []byte("x")); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected ErrClosed on closed fileTransport, got %v", err)
	}
}
