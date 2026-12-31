package siem

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// FuzzSIEMFormatAndEscape is Fuzz target #39: bombards all 4 SIEM formatters
// with arbitrary attacker-controlled strings and asserts wire-safety, escape
// invariants, Syslog byte cap, valid UTF-8, determinism, and valid JSON output.
func FuzzSIEMFormatAndEscape(f *testing.F) {
	f.Add("signal", "critical", "ouroboros-01", "honeytoken_redeemed", "camp-1", "198.51.100.1", "/.env", "a=1&b=2", "curl/8.7.1", "normal summary")
	f.Add("event", "high", "host|evil\\\r\n", "rule|pipe\\trail\\", "camp=1\\2", "2001:db8::1", "/path\"][sd@1 k=\"v\\", "q=\r\n\x00", "UA\x00\t\x7f", "line1\r\nline2\x00=val\\|pipe")
	f.Add("signal", "medium", "日本語ホスト", "very_long_rule_name_over_thirty_two_bytes_0123456789", "c", "127.0.0.1", strings.Repeat("攻", 4000), "", "", strings.Repeat("🔥界", 4000))
	f.Add("", "", "", "", "", "", "", "", "", string([]byte{0xff, 0xfe, 0x00, '\r', '\n', '|', '\\', '=', '"', ']'}))

	f.Fuzz(func(t *testing.T, recType, sev, host, rule, camp, ip, path, query, ua, summary string) {
		// Cap extreme single inputs to keep fuzz iterations fast while still exercising >16KiB truncation.
		if len(path) > 32768 {
			path = path[:32768]
		}
		if len(summary) > 32768 {
			summary = summary[:32768]
		}

		ev := Event{
			RecordType:     recType,
			EventID:        "ev-" + camp,
			Timestamp:      time.Date(2026, 12, 31, 12, 0, 0, 123456789, time.UTC),
			Host:           host,
			CampaignID:     camp,
			WorkerID:       "w-" + host,
			SourceIP:       ip,
			UserAgent:      ua,
			Method:         "POST",
			Path:           path,
			Query:          query,
			VHost:          host,
			JA4:            "t13d1516h2_8daaf6152771_b0da82dd1658",
			Protocol:       "https",
			RouteKind:      rule,
			Rule:           rule,
			Severity:       sev,
			ConfidenceTier: "L3",
			Depth:          2,
			Status:         200,
			Bytes:          1024,
			HoneyTokenID:   "ht-" + camp,
			TokenAction:    "redeemed",
			Summary:        summary,
			MITREIDs:       []string{"T1078", rule},
			Signals:        []string{rule},
		}
		opts := FormatOptions{
			Host:       host,
			PID:        host,
			Index:      camp,
			Source:     host,
			SourceType: rule,
			ProductVer: rule,
		}

		checkCommon := func(name string, b []byte) {
			if len(b) == 0 {
				t.Fatalf("%s returned empty bytes", name)
			}
			if b[len(b)-1] == '\n' {
				t.Fatalf("%s emitted trailing LF", name)
			}
			if bytes.IndexByte(b, '\r') >= 0 || bytes.IndexByte(b, '\n') >= 0 || bytes.IndexByte(b, 0) >= 0 {
				t.Fatalf("%s emitted raw CR/LF/NUL", name)
			}
			if !utf8.Valid(b) {
				t.Fatalf("%s emitted invalid UTF-8", name)
			}
		}

		// 1. CEF: strictly 7 unescaped pipes before rt=...
		cef := EncodeCEF(ev, opts)
		checkCommon("cef", cef)
		if !bytes.Equal(cef, EncodeCEF(ev, opts)) {
			t.Fatal("EncodeCEF not deterministic")
		}
		fields, ext, ok := splitCEFHeader(cef)
		if !ok {
			t.Fatalf("CEF missing 7 unescaped pipes: %q", string(cef))
		}
		if fields[0] != "CEF:0" || fields[1] != "Ouroboros" || fields[2] != "ActiveDefense" {
			t.Fatalf("CEF header corrupted: %+v", fields)
		}
		switch fields[6] {
		case "1", "3", "5", "8", "10":
		default:
			t.Fatalf("CEF severity field shifted/invalid: %q (fields=%+v)", fields[6], fields)
		}
		if !strings.HasPrefix(ext, "rt=") {
			t.Fatalf("CEF extension did not start with rt= (unescaped pipe leaked in header): %q", ext)
		}

		// 2. Syslog RFC 5424: <= 8192B, valid UTF-8, PRINTUSASCII header tokens, valid RFC 6587 framing.
		sl := EncodeSyslog5424(ev, opts)
		checkCommon("syslog", sl)
		if !bytes.Equal(sl, EncodeSyslog5424(ev, opts)) {
			t.Fatal("EncodeSyslog5424 not deterministic")
		}
		if len(sl) > DefaultSyslogMaxBytes {
			t.Fatalf("Syslog exceeded %d bytes: got %d", DefaultSyslogMaxBytes, len(sl))
		}
		slStr := string(sl)
		parts := strings.SplitN(slStr, " ", 7)
		if len(parts) < 7 {
			t.Fatalf("Syslog missing RFC 5424 header fields: %q", slStr)
		}
		switch parts[0] {
		case "<130>1", "<131>1", "<132>1", "<133>1", "<134>1":
		default:
			t.Fatalf("Syslog invalid PRI/version: %q", parts[0])
		}
		if parts[3] != "ouroboros" || len(parts[5]) > 32 {
			t.Fatalf("Syslog app/msgid invalid: app=%q msgid=%q", parts[3], parts[5])
		}
		for _, tok := range []string{parts[2], parts[3], parts[4], parts[5]} {
			for i := 0; i < len(tok); i++ {
				if tok[i] < 0x21 || tok[i] > 0x7e {
					t.Fatalf("Syslog header token %q has non-PRINTUSASCII byte %#x", tok, tok[i])
				}
			}
		}
		if !strings.HasPrefix(parts[6], "[ouroboros@"+EnterprisePEN+" ") {
			t.Fatalf("Syslog missing structured data prefix: %q", parts[6])
		}
		framed := FrameSyslogOctetCount(sl)
		wantLen := strconv.Itoa(len(sl)) + " "
		if !bytes.HasPrefix(framed, []byte(wantLen)) || len(framed) != len(wantLen)+len(sl) {
			t.Fatalf("FrameSyslogOctetCount malformed")
		}

		// 3. Splunk HEC: valid single-line JSON.
		hec := EncodeSplunkHEC(ev, opts)
		checkCommon("splunk-hec", hec)
		if !bytes.Equal(hec, EncodeSplunkHEC(ev, opts)) {
			t.Fatal("EncodeSplunkHEC not deterministic")
		}
		var hecObj map[string]any
		if err := json.Unmarshal(hec, &hecObj); err != nil {
			t.Fatalf("Splunk HEC invalid JSON: %v", err)
		}
		if _, ok := hecObj["event"]; !ok {
			t.Fatalf("Splunk HEC missing event object")
		}

		// 4. Elastic ECS 8.11.0: valid single-line JSON with mandatory fields.
		ecs := EncodeElasticECS(ev, opts)
		checkCommon("ecs", ecs)
		if !bytes.Equal(ecs, EncodeElasticECS(ev, opts)) {
			t.Fatal("EncodeElasticECS not deterministic")
		}
		var ecsObj map[string]any
		if err := json.Unmarshal(ecs, &ecsObj); err != nil {
			t.Fatalf("ECS invalid JSON: %v", err)
		}
		ecsMeta, _ := ecsObj["ecs"].(map[string]any)
		if ecsMeta == nil || ecsMeta["version"] != ECSVersion {
			t.Fatalf("ECS missing ecs.version=%s", ECSVersion)
		}
	})
}
