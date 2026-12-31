package forensics

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// TelemetryRecord is a normalized, credential-redacted telemetry event or
// active-defense signal streamed from Ouroboros native JSONL or OCSF v1.1.0
// (class_uid 2004) logs for offline SIEM conversion and forensic pipelines.
type TelemetryRecord struct {
	RecordType     string    `json:"record_type"`
	EventID        string    `json:"event_id,omitempty"`
	Timestamp      time.Time `json:"timestamp"`
	CampaignID     string    `json:"campaign_id,omitempty"`
	WorkerID       string    `json:"worker_id,omitempty"`
	SourceIP       string    `json:"source_ip,omitempty"`
	UserAgent      string    `json:"user_agent,omitempty"`
	Method         string    `json:"method,omitempty"`
	Path           string    `json:"path,omitempty"`
	Query          string    `json:"query,omitempty"`
	VHost          string    `json:"vhost,omitempty"`
	JA4            string    `json:"ja4,omitempty"`
	Protocol       string    `json:"protocol,omitempty"`
	RouteKind      string    `json:"route_kind,omitempty"`
	Rule           string    `json:"rule,omitempty"`
	Severity       string    `json:"severity,omitempty"`
	ConfidenceTier string    `json:"confidence_tier,omitempty"`
	Depth          int       `json:"depth,omitempty"`
	Status         int       `json:"status,omitempty"`
	LatencyMS      int64     `json:"latency_ms,omitempty"`
	Bytes          int       `json:"bytes,omitempty"`
	HoneyTokenID   string    `json:"honeytoken_id,omitempty"`
	TokenAction    string    `json:"token_action,omitempty"`
	ResourceID     string    `json:"resource_id,omitempty"`
	Summary        string    `json:"summary,omitempty"`
	MITREIDs       []string  `json:"mitre_ids,omitempty"`
	Signals        []string  `json:"signals,omitempty"`
}

// ParseRecords streams native Ouroboros JSONL and/or OCSF v1.1.0 (class_uid 2004)
// records from r, invoking fn for each valid normalized TelemetryRecord.
//
// It enforces the same bounded line/stream limits as Analyze (MaxLineBytes per
// line, MaxInputBytes total). Oversized or malformed lines increment errs and
// are skipped without aborting the stream. If fn returns a non-nil error,
// streaming stops immediately and that error is returned.
func ParseRecords(r io.Reader, fn func(TelemetryRecord) error) (parsed int, errs int, err error) {
	if r == nil {
		return 0, 0, errors.New("forensics: nil reader")
	}

	br := bufio.NewReaderSize(r, 64<<10)
	var totalBytes int64
	lineBuf := make([]byte, 0, 4096)

	for {
		line, oversized, eof, rerr := readBoundedLine(br, lineBuf[:0], &totalBytes)
		if rerr != nil {
			return parsed, errs, rerr
		}
		if oversized {
			errs++
		} else if len(line) > 0 {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				rec, ok := parseSingleTelemetryLine(trimmed)
				if !ok {
					errs++
				} else {
					if fn != nil {
						if cbErr := fn(rec); cbErr != nil {
							return parsed, errs, cbErr
						}
					}
					parsed++
				}
			}
		}
		if eof {
			break
		}
	}

	return parsed, errs, nil
}

// ParseRecordsFile safely opens a regular, non-symlink JSONL/OCSF telemetry
// file within MaxInputBytes (using Lstat + SameFile TOCTOU verification) and
// streams normalized TelemetryRecord values via ParseRecords.
func ParseRecordsFile(path string, fn func(TelemetryRecord) error) (parsed int, errs int, err error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return 0, 0, fmt.Errorf("%w: empty path", ErrInvalidFile)
	}
	info, err := os.Lstat(trimmed)
	if err != nil {
		return 0, 0, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return 0, 0, fmt.Errorf("%w: symbolic links are rejected", ErrInvalidFile)
	}
	if !info.Mode().IsRegular() {
		return 0, 0, fmt.Errorf("%w: expected a regular file", ErrInvalidFile)
	}
	if info.Size() > MaxInputBytes {
		return 0, 0, fmt.Errorf("%w: file size %d exceeds %d bytes", ErrInputTooLarge, info.Size(), MaxInputBytes)
	}

	f, err := os.Open(trimmed)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()

	opened, err := f.Stat()
	if err != nil {
		return 0, 0, err
	}
	if !os.SameFile(info, opened) || !opened.Mode().IsRegular() {
		return 0, 0, fmt.Errorf("%w: input changed while opening", ErrInvalidFile)
	}
	if opened.Size() > MaxInputBytes {
		return 0, 0, fmt.Errorf("%w: file size %d exceeds %d bytes", ErrInputTooLarge, opened.Size(), MaxInputBytes)
	}

	return ParseRecords(f, fn)
}

func parseSingleTelemetryLine(trimmed []byte) (TelemetryRecord, bool) {
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return TelemetryRecord{}, false
	}
	var raw rawLine
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return TelemetryRecord{}, false
	}
	rec, ok := normalizeRawLine(&raw)
	if !ok {
		return TelemetryRecord{}, false
	}
	return buildTelemetryRecord(&raw, rec), true
}

func buildTelemetryRecord(raw *rawLine, rec normalizedRecord) TelemetryRecord {
	sourceIP := rec.ip
	if _, canonical, ok := classifyIP(rec.ip); ok {
		sourceIP = canonical
	}

	pathStr := rec.path
	var queryStr string
	if rec.source == "native" && raw.Event != nil {
		queryStr = cleanField(raw.Event.Query, maxFieldLen)
	} else if rec.source == "ocsf" {
		queryStr = cleanField(unmappedString(raw.Unmapped, "query"), maxFieldLen)
	}
	if idx := strings.IndexByte(pathStr, '?'); idx >= 0 {
		if queryStr == "" {
			queryStr = cleanField(pathStr[idx+1:], maxFieldLen)
		}
		pathStr = pathStr[:idx]
	}
	queryStr = cleanField(redactQuerySecrets(queryStr), maxFieldLen)

	eventID := ""
	if rec.source == "ocsf" && raw.FindingInfo != nil {
		eventID = cleanField(raw.FindingInfo.UID, maxFieldLen)
	}
	if eventID == "" && rec.seq > 0 {
		prefix := "evt-"
		if rec.kind == "signal" {
			prefix = "sig-"
		}
		cid := rec.campaignID
		if cid == "" {
			cid = "unattributed"
		}
		eventID = cleanField(prefix+cid+"-"+strconv.FormatUint(rec.seq, 10), maxFieldLen)
	}

	proto := inferProtocol(rec)

	var signals []string
	if len(rec.extraSignals) > 0 {
		signals = slices.Clone(rec.extraSignals)
	} else if rec.source == "ocsf" && raw.Unmapped != nil {
		if rawSigs, ok := raw.Unmapped["signals"].([]any); ok && len(rawSigs) > 0 {
			signals = make([]string, 0, min(len(rawSigs), 16))
			for _, item := range rawSigs {
				if s, ok := item.(string); ok {
					if cs := cleanField(s, 64); cs != "" {
						signals = append(signals, cs)
					}
				}
				if len(signals) >= 16 {
					break
				}
			}
			if len(signals) == 0 {
				signals = nil
			}
		}
	}

	var mitreIDs []string
	if hits := matchMITRE(rec); len(hits) > 0 {
		mitreIDs = make([]string, 0, len(hits))
		for _, h := range hits {
			mitreIDs = append(mitreIDs, h.id)
		}
	}

	tier := inferTelemetryConfidenceTier(raw, rec, signals)

	sev := rec.severity
	if sev == "" {
		if rec.kind == "signal" {
			sev = normalizeSeverity("", rec.rule)
		} else {
			sev = "info"
		}
	}

	summary := rec.summary
	if summary == "" {
		summary = synthesizeTelemetrySummary(rec, pathStr)
	}
	summary = cleanField(redactSensitiveText(summary), maxSummaryLen)

	return TelemetryRecord{
		RecordType:     rec.kind,
		EventID:        eventID,
		Timestamp:      rec.at,
		CampaignID:     rec.campaignID,
		WorkerID:       rec.workerID,
		SourceIP:       sourceIP,
		UserAgent:      rec.userAgent,
		Method:         rec.method,
		Path:           pathStr,
		Query:          queryStr,
		VHost:          rec.vhost,
		JA4:            rec.ja4,
		Protocol:       proto,
		RouteKind:      rec.routeKind,
		Rule:           rec.rule,
		Severity:       sev,
		ConfidenceTier: tier,
		Depth:          rec.depth,
		Status:         rec.status,
		LatencyMS:      rec.latencyMS,
		Bytes:          rec.bytes,
		HoneyTokenID:   rec.honeyTokenID,
		TokenAction:    rec.tokenAction,
		ResourceID:     rec.resourceID,
		Summary:        summary,
		MITREIDs:       mitreIDs,
		Signals:        signals,
	}
}

func inferTelemetryConfidenceTier(raw *rawLine, rec normalizedRecord, signals []string) string {
	if rec.source == "ocsf" && raw != nil && raw.Unmapped != nil {
		cand := strings.ToUpper(strings.TrimSpace(unmappedString(raw.Unmapped, "confidence_tier")))
		if tierRank(cand) > 0 {
			return cand
		}
	}
	tier := "L1"
	promote := func(cand string) {
		if tierRank(cand) > tierRank(tier) {
			tier = cand
		}
	}
	if rec.rule != "" {
		promote(ruleConfidenceTier(rec.rule))
	}
	for _, s := range signals {
		promote(ruleConfidenceTier(s))
	}
	switch {
	case rec.depth >= 4:
		promote("L4")
	case rec.depth > 0 || rec.tokenAction == "redeemed":
		promote("L3")
	case isProbeEvent(rec):
		promote("L2")
	}
	return tier
}

func synthesizeTelemetrySummary(rec normalizedRecord, cleanPath string) string {
	var b strings.Builder
	if rec.method != "" && cleanPath != "" {
		b.WriteString(rec.method)
		b.WriteByte(' ')
		b.WriteString(cleanPath)
	} else if cleanPath != "" {
		b.WriteString(cleanPath)
	} else if rec.method != "" {
		b.WriteString(rec.method)
	}
	if rec.status > 0 {
		if b.Len() > 0 {
			b.WriteString(" -> ")
		}
		b.WriteString(strconv.Itoa(rec.status))
	}
	label := rec.routeKind
	if label == "" {
		label = rec.rule
	}
	if label != "" {
		if b.Len() > 0 {
			b.WriteString(" (")
			b.WriteString(label)
			b.WriteByte(')')
		} else {
			b.WriteString(label)
		}
	}
	return b.String()
}

func isSensitiveParamKey(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "password", "passwd", "pwd", "pass", "passphrase",
		"secret", "client_secret", "token", "access_token", "refresh_token",
		"id_token", "api_key", "apikey", "auth", "authorization",
		"private_key", "credential", "credentials", "session_secret":
		return true
	default:
		return false
	}
}

// redactQuerySecrets masks values of sensitive query parameters while leaving
// non-sensitive parameters and structural delimiters intact.
func redactQuerySecrets(query string) string {
	if query == "" {
		return ""
	}
	var out strings.Builder
	out.Grow(len(query))
	start := 0
	for start <= len(query) {
		end := start
		for end < len(query) && query[end] != '&' && query[end] != ';' {
			end++
		}
		part := query[start:end]
		if eq := strings.IndexByte(part, '='); eq >= 0 {
			k := part[:eq]
			if isSensitiveParamKey(k) {
				out.WriteString(k)
				out.WriteString("=[REDACTED]")
			} else {
				out.WriteString(part)
			}
		} else {
			out.WriteString(part)
		}
		if end >= len(query) {
			break
		}
		out.WriteByte(query[end])
		start = end + 1
	}
	return out.String()
}

var sensitiveTextMarkers = []struct {
	prefix string
	sep    byte // '=' or ':' or ' '
}{
	{"authorization: bearer ", ' '},
	{"authorization: basic ", ' '},
	{"client_secret=", '='},
	{"refresh_token=", '='},
	{"access_token=", '='},
	{"private_key=", '='},
	{"passphrase=", '='},
	{"password=", '='},
	{"password:", ':'},
	{"passwd=", '='},
	{"passwd:", ':'},
	{"secret=", '='},
	{"secret:", ':'},
	{"api_key=", '='},
	{"apikey=", '='},
	{"bearer ", ' '},
	{"pwd=", '='},
	{"pwd:", ':'},
	{"pass=", '='},
}

// redactSensitiveText masks plaintext credentials (passwords, secrets, Bearer/Basic
// tokens) in free-form summary lines using a linear scan without regular expressions.
func redactSensitiveText(s string) string {
	if s == "" {
		return ""
	}
	var out strings.Builder
	i := 0
	changed := false

	for i < len(s) {
		matched := false
		if i == 0 || !isIdentChar(s[i-1]) {
			for _, m := range sensitiveTextMarkers {
				if hasASCIIPrefixFold(s[i:], m.prefix) {
					if !changed {
						out.Grow(len(s) + 16)
						out.WriteString(s[:i])
						changed = true
					}
					valStart := i + len(m.prefix)
					// Preserve optional spaces after ':' before the secret value.
					if m.sep == ':' {
						for valStart < len(s) && (s[valStart] == ' ' || s[valStart] == '\t') {
							valStart++
						}
					}
					out.WriteString(s[i:valStart])
					valEnd := scanSecretValueEnd(s, valStart)
					out.WriteString("[REDACTED]")
					i = valEnd
					matched = true
					break
				}
			}
		}
		if !matched {
			if changed {
				out.WriteByte(s[i])
			}
			i++
		}
	}

	if !changed {
		return s
	}
	return out.String()
}

func hasASCIIPrefixFold(s, lowerPrefix string) bool {
	if len(s) < len(lowerPrefix) {
		return false
	}
	for i := 0; i < len(lowerPrefix); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lowerPrefix[i] {
			return false
		}
	}
	return true
}

func isIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func scanSecretValueEnd(s string, start int) int {
	if start >= len(s) {
		return start
	}
	if s[start] == '"' || s[start] == '\'' {
		quote := s[start]
		for j := start + 1; j < len(s); j++ {
			if s[j] == '\\' && j+1 < len(s) {
				j++
				continue
			}
			if s[j] == quote {
				return j + 1
			}
		}
		return len(s)
	}
	j := start
	for j < len(s) {
		c := s[j]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '&' || c == ';' || c == ',' || c == ')' || c == ']' || c == '}' {
			break
		}
		j++
	}
	return j
}
