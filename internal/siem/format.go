package siem

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	syslogHostMaxBytes  = 255
	syslogPIDMaxBytes   = 128
	syslogMsgIDMaxBytes = 32
	syslogSDParamMax    = 220
)

// FormatEvent encodes a single Event into the requested SIEM format.
// Returned bytes never have a trailing newline and never contain raw CR, LF, or NUL bytes.
func FormatEvent(format string, ev Event, opts FormatOptions) ([]byte, error) {
	if err := ValidateFormat(format); err != nil {
		return nil, err
	}
	switch NormalizeFormat(format) {
	case FormatCEF:
		return EncodeCEF(ev, opts), nil
	case FormatSyslog:
		return EncodeSyslog5424(ev, opts), nil
	case FormatSplunkHEC:
		return EncodeSplunkHEC(ev, opts), nil
	case FormatECS:
		return EncodeElasticECS(ev, opts), nil
	default:
		return nil, fmt.Errorf("%w: must be one of %q, %q, %q, %q",
			ErrInvalidFormat, FormatCEF, FormatSyslog, FormatSplunkHEC, FormatECS)
	}
}

// FormatBatch encodes zero or more events into newline-delimited records for the requested SIEM format.
func FormatBatch(format string, events []Event, opts FormatOptions) ([]byte, error) {
	if err := ValidateFormat(format); err != nil {
		return nil, err
	}
	norm := NormalizeFormat(format)
	if len(events) == 0 {
		return []byte{}, nil
	}
	var buf bytes.Buffer
	buf.Grow(len(events) * 384)
	for _, ev := range events {
		line, err := FormatEvent(norm, ev, opts)
		if err != nil {
			return nil, err
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	return buf.Bytes(), nil
}

// EncodeCEF formats ev as a single-line ArcSight CEF:0 record with no trailing newline.
// Header fields escape backslash and pipe and neutralize control characters so the
// header prefix contains strictly 7 unescaped pipe separators. Extension values escape
// backslash, equals, CR, and LF, and strip NUL bytes, in a fixed deterministic key order.
func EncodeCEF(ev Event, opts FormatOptions) []byte {
	ts := resolveTimestamp(ev.Timestamp)
	recType := resolveRecordType(ev.RecordType)
	sevLabel := normalizeSeverity(ev.Severity)
	host := resolveHost(ev.Host, opts.Host)
	ver := resolveProductVer(opts.ProductVer)
	sigID := resolveSigID(ev, recType)
	name := resolveEventName(ev, recType)
	msg := resolveMessage(ev, sigID)

	var b strings.Builder
	b.Grow(384)

	// Header: CEF:0|Ouroboros|ActiveDefense|<ver>|<sigID>|<name>|<sev>|<ext>
	b.WriteString("CEF:0|Ouroboros|ActiveDefense|")
	b.WriteString(escapeCEFHeader(ver, Version))
	b.WriteByte('|')
	b.WriteString(escapeCEFHeader(sigID, "ouroboros_event"))
	b.WriteByte('|')
	b.WriteString(escapeCEFHeader(name, "Ouroboros Telemetry Event"))
	b.WriteByte('|')
	b.WriteString(strconv.Itoa(cefSeverity(sevLabel)))
	b.WriteByte('|')

	// Fixed extension key order:
	// rt, cat, src, requestMethod, request, requestClientApplication, act,
	// cs1/cs1Label(CampaignID), cs2/cs2Label(WorkerID), cs3/cs3Label(HoneyTokenID),
	// cs4/cs4Label(MITRE), cs5/cs5Label(JA4), cs6/cs6Label(Protocol),
	// cn1/cn1Label(CausalDepth), cn2/cn2Label(HTTPStatus), dhost, externalId, msg
	firstExt := true
	writeExtRaw := func(key, val string) {
		if val == "" {
			return
		}
		if !firstExt {
			b.WriteByte(' ')
		}
		firstExt = false
		b.WriteString(key)
		b.WriteByte('=')
		b.WriteString(val)
	}
	writeExt := func(key, val string) {
		if val == "" {
			return
		}
		writeExtRaw(key, escapeCEFExtValue(val))
	}
	writeLabeled := func(valKey, val, labelKey, label string) {
		if val == "" {
			return
		}
		esc := escapeCEFExtValue(val)
		if esc == "" {
			return
		}
		writeExtRaw(valKey, esc)
		writeExtRaw(labelKey, label)
	}

	writeExtRaw("rt", strconv.FormatInt(ts.UnixMilli(), 10))
	writeExt("cat", firstNonEmpty(ev.RouteKind, recType))
	writeExt("src", ev.SourceIP)
	writeExt("requestMethod", ev.Method)

	reqURI := ev.Path
	if ev.Query != "" {
		if reqURI != "" {
			reqURI = reqURI + "?" + ev.Query
		} else {
			reqURI = "?" + ev.Query
		}
	}
	writeExt("request", reqURI)
	writeExt("requestClientApplication", ev.UserAgent)
	writeExt("act", ev.TokenAction)

	writeLabeled("cs1", ev.CampaignID, "cs1Label", "CampaignID")
	writeLabeled("cs2", ev.WorkerID, "cs2Label", "WorkerID")
	writeLabeled("cs3", ev.HoneyTokenID, "cs3Label", "HoneyTokenID")
	if mitre := joinNonEmpty(ev.MITREIDs, ","); mitre != "" {
		writeLabeled("cs4", mitre, "cs4Label", "MITRE")
	}
	writeLabeled("cs5", ev.JA4, "cs5Label", "JA4")
	writeLabeled("cs6", ev.Protocol, "cs6Label", "Protocol")
	if ev.Depth > 0 {
		writeExtRaw("cn1", strconv.Itoa(ev.Depth))
		writeExtRaw("cn1Label", "CausalDepth")
	}
	if ev.Status > 0 {
		writeExtRaw("cn2", strconv.Itoa(ev.Status))
		writeExtRaw("cn2Label", "HTTPStatus")
	}

	writeExt("dhost", firstNonEmpty(ev.VHost, host))
	writeExt("externalId", ev.EventID)
	msgEsc := escapeCEFExtValue(msg)
	if msgEsc == "" {
		msgEsc = "ouroboros_event"
	}
	writeExtRaw("msg", msgEsc)

	return []byte(b.String())
}

// EncodeSyslog5424 formats ev as a single RFC 5424 Syslog message with no trailing newline.
// Header tokens are restricted to PRINTUSASCII ([0x21..0x7e]), SD-PARAM values escape
// backslash, double quote, and closing bracket, and the full message is truncated on a
// UTF-8 rune boundary to stay strictly within DefaultSyslogMaxBytes (8192 bytes).
func EncodeSyslog5424(ev Event, opts FormatOptions) []byte {
	ts := resolveTimestamp(ev.Timestamp)
	recType := resolveRecordType(ev.RecordType)
	sevLabel := normalizeSeverity(ev.Severity)
	pri := DefaultSyslogFacility*8 + syslogSeverity(sevLabel)
	host := sanitizeSyslogToken(resolveHost(ev.Host, opts.Host), syslogHostMaxBytes, "ouroboros")
	pid := sanitizeSyslogToken(opts.PID, syslogPIDMaxBytes, "-")
	msgid := sanitizeSyslogToken(firstNonEmpty(ev.Rule, ev.RouteKind, recType), syslogMsgIDMaxBytes, "-")
	ver := resolveProductVer(opts.ProductVer)
	sigID := resolveSigID(ev, recType)
	msg := resolveMessage(ev, sigID)

	var header bytes.Buffer
	header.Grow(512)

	header.WriteByte('<')
	header.WriteString(strconv.Itoa(pri))
	header.WriteString(">1 ")
	header.WriteString(formatRFC3339UTC(ts))
	header.WriteByte(' ')
	header.WriteString(host)
	header.WriteString(" ouroboros ")
	header.WriteString(pid)
	header.WriteByte(' ')
	header.WriteString(msgid)
	header.WriteString(" [ouroboros@")
	header.WriteString(EnterprisePEN)

	// Cap total structured-data budget so header + SD always leaves ample room for <msg>
	// and can never exceed DefaultSyslogMaxBytes.
	const maxSDBytes = 3800
	sdStart := header.Len()
	appendSD := func(key, val string) {
		if val == "" {
			return
		}
		escaped := escapeSyslogSDParamBounded(val, syslogSDParamMax)
		if escaped == "" {
			return
		}
		needed := 1 + len(key) + 2 + len(escaped) + 1 // space + key + =" + val + "
		if (header.Len()-sdStart)+needed > maxSDBytes {
			return
		}
		header.WriteByte(' ')
		header.WriteString(key)
		header.WriteString(`="`)
		header.WriteString(escaped)
		header.WriteByte('"')
	}

	appendSD("record_type", recType)
	appendSD("severity", sevLabel)
	appendSD("event_id", ev.EventID)
	appendSD("campaign_id", ev.CampaignID)
	appendSD("worker_id", ev.WorkerID)
	appendSD("source_ip", ev.SourceIP)
	appendSD("method", ev.Method)
	appendSD("path", ev.Path)
	appendSD("vhost", ev.VHost)
	appendSD("protocol", ev.Protocol)
	appendSD("route_kind", ev.RouteKind)
	appendSD("rule", ev.Rule)
	appendSD("confidence_tier", ev.ConfidenceTier)
	if ev.Depth > 0 {
		appendSD("depth", strconv.Itoa(ev.Depth))
	}
	if ev.Status > 0 {
		appendSD("status", strconv.Itoa(ev.Status))
	}
	appendSD("honeytoken_id", ev.HoneyTokenID)
	appendSD("token_action", ev.TokenAction)
	appendSD("ja4", ev.JA4)
	if mitre := joinNonEmpty(ev.MITREIDs, ","); mitre != "" {
		appendSD("mitre", mitre)
	}
	appendSD("ver", ver)

	header.WriteByte(']')

	cleanMsg := sanitizeSingleLineUTF8(msg)
	if cleanMsg == "" {
		cleanMsg = sigID
		cleanMsg = sanitizeSingleLineUTF8(cleanMsg)
		if cleanMsg == "" {
			cleanMsg = "ouroboros_event"
		}
	}

	remaining := DefaultSyslogMaxBytes - header.Len() - 1 // 1 byte for space before <msg>
	if remaining <= 0 {
		return truncateUTF8Bytes(header.Bytes(), DefaultSyslogMaxBytes)
	}

	header.WriteByte(' ')
	header.WriteString(truncateUTF8String(cleanMsg, remaining))
	return header.Bytes()
}

// FrameSyslogOctetCount wraps msg in RFC 6587 Section 3.4.1 octet-counting framing:
// "<len> <msg>". It returns a newly allocated slice without mutating msg.
func FrameSyslogOctetCount(msg []byte) []byte {
	lenPrefix := strconv.Itoa(len(msg))
	out := make([]byte, len(lenPrefix)+1+len(msg))
	copy(out, lenPrefix)
	out[len(lenPrefix)] = ' '
	copy(out[len(lenPrefix)+1:], msg)
	return out
}

type splunkHECEnvelope struct {
	Time       float64        `json:"time"`
	Host       string         `json:"host"`
	Source     string         `json:"source"`
	SourceType string         `json:"sourcetype"`
	Index      string         `json:"index,omitempty"`
	Event      splunkHECEvent `json:"event"`
}

type splunkHECEvent struct {
	Version        string   `json:"version"`
	RecordType     string   `json:"record_type"`
	EventID        string   `json:"event_id,omitempty"`
	Timestamp      string   `json:"timestamp"`
	CampaignID     string   `json:"campaign_id,omitempty"`
	WorkerID       string   `json:"worker_id,omitempty"`
	SourceIP       string   `json:"source_ip,omitempty"`
	UserAgent      string   `json:"user_agent,omitempty"`
	Method         string   `json:"method,omitempty"`
	Path           string   `json:"path,omitempty"`
	Query          string   `json:"query,omitempty"`
	VHost          string   `json:"vhost,omitempty"`
	JA4            string   `json:"ja4,omitempty"`
	Protocol       string   `json:"protocol,omitempty"`
	RouteKind      string   `json:"route_kind,omitempty"`
	Rule           string   `json:"rule,omitempty"`
	Severity       string   `json:"severity"`
	ConfidenceTier string   `json:"confidence_tier,omitempty"`
	Depth          int      `json:"depth,omitempty"`
	Status         int      `json:"status,omitempty"`
	LatencyMS      int64    `json:"latency_ms,omitempty"`
	Bytes          int      `json:"bytes,omitempty"`
	HoneyTokenID   string   `json:"honeytoken_id,omitempty"`
	TokenAction    string   `json:"token_action,omitempty"`
	ResourceID     string   `json:"resource_id,omitempty"`
	Summary        string   `json:"summary"`
	MITREIDs       []string `json:"mitre_ids,omitempty"`
	Signals        []string `json:"signals,omitempty"`
}

// EncodeSplunkHEC formats ev as a single-line Splunk HEC JSON object (SetEscapeHTML(false))
// with no trailing newline.
func EncodeSplunkHEC(ev Event, opts FormatOptions) []byte {
	ts := resolveTimestamp(ev.Timestamp)
	recType := resolveRecordType(ev.RecordType)
	sevLabel := normalizeSeverity(ev.Severity)
	host := resolveHost(ev.Host, opts.Host)
	ver := resolveProductVer(opts.ProductVer)
	sigID := resolveSigID(ev, recType)
	msg := resolveMessage(ev, sigID)

	source := sanitizeJSONString(strings.TrimSpace(opts.Source))
	if source == "" {
		source = "ouroboros"
	}
	sourceType := sanitizeJSONString(strings.TrimSpace(opts.SourceType))
	if sourceType == "" {
		sourceType = "ouroboros:telemetry"
	}

	env := splunkHECEnvelope{
		Time:       float64(ts.UnixMilli()) / 1000.0,
		Host:       sanitizeJSONString(host),
		Source:     source,
		SourceType: sourceType,
		Index:      sanitizeJSONString(strings.TrimSpace(opts.Index)),
		Event: splunkHECEvent{
			Version:        sanitizeJSONString(ver),
			RecordType:     sanitizeJSONString(recType),
			EventID:        sanitizeJSONString(ev.EventID),
			Timestamp:      formatRFC3339UTC(ts),
			CampaignID:     sanitizeJSONString(ev.CampaignID),
			WorkerID:       sanitizeJSONString(ev.WorkerID),
			SourceIP:       sanitizeJSONString(ev.SourceIP),
			UserAgent:      sanitizeJSONString(ev.UserAgent),
			Method:         sanitizeJSONString(ev.Method),
			Path:           sanitizeJSONString(ev.Path),
			Query:          sanitizeJSONString(ev.Query),
			VHost:          sanitizeJSONString(ev.VHost),
			JA4:            sanitizeJSONString(ev.JA4),
			Protocol:       sanitizeJSONString(ev.Protocol),
			RouteKind:      sanitizeJSONString(ev.RouteKind),
			Rule:           sanitizeJSONString(ev.Rule),
			Severity:       sevLabel,
			ConfidenceTier: sanitizeJSONString(ev.ConfidenceTier),
			Depth:          ev.Depth,
			Status:         ev.Status,
			LatencyMS:      ev.LatencyMS,
			Bytes:          ev.Bytes,
			HoneyTokenID:   sanitizeJSONString(ev.HoneyTokenID),
			TokenAction:    sanitizeJSONString(ev.TokenAction),
			ResourceID:     sanitizeJSONString(ev.ResourceID),
			Summary:        sanitizeJSONString(msg),
			MITREIDs:       sanitizeStringSlice(ev.MITREIDs),
			Signals:        sanitizeStringSlice(ev.Signals),
		},
	}
	return encodeJSONLine(env)
}

type ecsDocument struct {
	Timestamp string        `json:"@timestamp"`
	ECS       ecsMeta       `json:"ecs"`
	Message   string        `json:"message"`
	Host      ecsHost       `json:"host"`
	Event     ecsEvent      `json:"event"`
	Source    *ecsSource    `json:"source,omitempty"`
	HTTP      *ecsHTTP      `json:"http,omitempty"`
	URL       *ecsURL       `json:"url,omitempty"`
	UserAgent *ecsUserAgent `json:"user_agent,omitempty"`
	Network   *ecsNetwork   `json:"network,omitempty"`
	Threat    *ecsThreat    `json:"threat,omitempty"`
	Ouroboros ecsOuroboros  `json:"ouroboros"`
}

type ecsMeta struct {
	Version string `json:"version"`
}

type ecsHost struct {
	Name string `json:"name"`
}

type ecsEvent struct {
	ID       string   `json:"id"`
	Kind     string   `json:"kind"`
	Category []string `json:"category"`
	Type     []string `json:"type"`
	Action   string   `json:"action"`
	Severity int      `json:"severity"`
	Outcome  string   `json:"outcome"`
	Module   string   `json:"module"`
	Dataset  string   `json:"dataset"`
}

type ecsSource struct {
	IP string `json:"ip"`
}

type ecsHTTP struct {
	Request  *ecsHTTPRequest  `json:"request,omitempty"`
	Response *ecsHTTPResponse `json:"response,omitempty"`
}

type ecsHTTPRequest struct {
	Method string `json:"method"`
}

type ecsHTTPResponse struct {
	StatusCode int `json:"status_code,omitempty"`
	Bytes      int `json:"bytes,omitempty"`
}

type ecsURL struct {
	Path   string `json:"path,omitempty"`
	Query  string `json:"query,omitempty"`
	Domain string `json:"domain,omitempty"`
}

type ecsUserAgent struct {
	Original string `json:"original"`
}

type ecsNetwork struct {
	Protocol string `json:"protocol"`
}

type ecsThreat struct {
	Framework string        `json:"framework"`
	Technique ecsThreatTech `json:"technique"`
}

type ecsThreatTech struct {
	ID []string `json:"id"`
}

type ecsOuroboros struct {
	Version        string   `json:"version"`
	RecordType     string   `json:"record_type"`
	SeverityLabel  string   `json:"severity_label"`
	CampaignID     string   `json:"campaign_id,omitempty"`
	WorkerID       string   `json:"worker_id,omitempty"`
	VHost          string   `json:"vhost,omitempty"`
	JA4            string   `json:"ja4,omitempty"`
	RouteKind      string   `json:"route_kind,omitempty"`
	Rule           string   `json:"rule,omitempty"`
	ConfidenceTier string   `json:"confidence_tier,omitempty"`
	Depth          int      `json:"depth,omitempty"`
	LatencyMS      int64    `json:"latency_ms,omitempty"`
	HoneyTokenID   string   `json:"honeytoken_id,omitempty"`
	TokenAction    string   `json:"token_action,omitempty"`
	ResourceID     string   `json:"resource_id,omitempty"`
	Signals        []string `json:"signals,omitempty"`
}

// EncodeElasticECS formats ev as a single-line Elastic Common Schema (ECS 8.11.0)
// NDJSON document (SetEscapeHTML(false)) with no trailing newline.
func EncodeElasticECS(ev Event, opts FormatOptions) []byte {
	ts := resolveTimestamp(ev.Timestamp)
	recType := resolveRecordType(ev.RecordType)
	sevLabel := normalizeSeverity(ev.Severity)
	host := resolveHost(ev.Host, opts.Host)
	ver := resolveProductVer(opts.ProductVer)
	sigID := resolveSigID(ev, recType)
	msg := resolveMessage(ev, sigID)

	eventID := sanitizeJSONString(ev.EventID)
	if eventID == "" {
		eventID = recType + "-" + strconv.FormatInt(ts.UnixMilli(), 10)
	}

	kind := "event"
	evTypes := []string{"access"}
	dataset := "ouroboros.event"
	if recType == "signal" {
		kind = "alert"
		evTypes = []string{"indicator"}
		dataset = "ouroboros.signal"
	}

	action := sanitizeJSONString(firstNonEmpty(ev.TokenAction, ev.Rule, ev.RouteKind, "observed"))
	outcome := "success"
	if ev.Status >= 400 {
		outcome = "failure"
	}

	doc := ecsDocument{
		Timestamp: formatRFC3339UTC(ts),
		ECS:       ecsMeta{Version: ECSVersion},
		Message:   sanitizeJSONString(msg),
		Host:      ecsHost{Name: sanitizeJSONString(host)},
		Event: ecsEvent{
			ID:       eventID,
			Kind:     kind,
			Category: []string{"intrusion_detection"},
			Type:     evTypes,
			Action:   action,
			Severity: cefSeverity(sevLabel),
			Outcome:  outcome,
			Module:   "ouroboros",
			Dataset:  dataset,
		},
		Ouroboros: ecsOuroboros{
			Version:        sanitizeJSONString(ver),
			RecordType:     sanitizeJSONString(recType),
			SeverityLabel:  sevLabel,
			CampaignID:     sanitizeJSONString(ev.CampaignID),
			WorkerID:       sanitizeJSONString(ev.WorkerID),
			VHost:          sanitizeJSONString(ev.VHost),
			JA4:            sanitizeJSONString(ev.JA4),
			RouteKind:      sanitizeJSONString(ev.RouteKind),
			Rule:           sanitizeJSONString(ev.Rule),
			ConfidenceTier: sanitizeJSONString(ev.ConfidenceTier),
			Depth:          ev.Depth,
			LatencyMS:      ev.LatencyMS,
			HoneyTokenID:   sanitizeJSONString(ev.HoneyTokenID),
			TokenAction:    sanitizeJSONString(ev.TokenAction),
			ResourceID:     sanitizeJSONString(ev.ResourceID),
			Signals:        sanitizeStringSlice(ev.Signals),
		},
	}

	if ip := sanitizeJSONString(ev.SourceIP); ip != "" {
		doc.Source = &ecsSource{IP: ip}
	}

	method := sanitizeJSONString(ev.Method)
	if method != "" || ev.Status > 0 || ev.Bytes > 0 {
		h := &ecsHTTP{}
		if method != "" {
			h.Request = &ecsHTTPRequest{Method: method}
		}
		if ev.Status > 0 || ev.Bytes > 0 {
			h.Response = &ecsHTTPResponse{
				StatusCode: ev.Status,
				Bytes:      ev.Bytes,
			}
		}
		doc.HTTP = h
	}

	urlPath := sanitizeJSONString(ev.Path)
	urlQuery := sanitizeJSONString(ev.Query)
	urlDomain := sanitizeJSONString(ev.VHost)
	if urlPath != "" || urlQuery != "" || urlDomain != "" {
		doc.URL = &ecsURL{
			Path:   urlPath,
			Query:  urlQuery,
			Domain: urlDomain,
		}
	}

	if ua := sanitizeJSONString(ev.UserAgent); ua != "" {
		doc.UserAgent = &ecsUserAgent{Original: ua}
	}

	if proto := sanitizeJSONString(ev.Protocol); proto != "" {
		doc.Network = &ecsNetwork{Protocol: proto}
	}

	if mitre := sanitizeStringSlice(ev.MITREIDs); len(mitre) > 0 {
		doc.Threat = &ecsThreat{
			Framework: "MITRE ATT&CK",
			Technique: ecsThreatTech{ID: mitre},
		}
	}

	return encodeJSONLine(doc)
}

func encodeJSONLine(v any) []byte {
	var buf bytes.Buffer
	buf.Grow(512)
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return []byte("{}")
	}
	b := buf.Bytes()
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return b
}

func resolveTimestamp(ts time.Time) time.Time {
	if ts.IsZero() {
		return time.Unix(0, 0).UTC()
	}
	return ts.UTC()
}

func formatRFC3339UTC(ts time.Time) string {
	u := ts.UTC()
	if u.Nanosecond() == 0 {
		return u.Format(time.RFC3339)
	}
	// Truncate to microseconds (<= 6 fractional digits) for strict RFC 5424 compatibility.
	return u.Truncate(time.Microsecond).Format(time.RFC3339Nano)
}

func resolveRecordType(rt string) string {
	switch strings.ToLower(strings.TrimSpace(rt)) {
	case "signal":
		return "signal"
	default:
		return "event"
	}
}

func normalizeSeverity(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	default:
		return "info"
	}
}

func cefSeverity(sev string) int {
	switch sev {
	case "low":
		return 3
	case "medium":
		return 5
	case "high":
		return 8
	case "critical":
		return 10
	default:
		return 1
	}
}

func syslogSeverity(sev string) int {
	switch sev {
	case "critical":
		return 2
	case "high":
		return 3
	case "medium":
		return 4
	case "low":
		return 5
	default:
		return 6
	}
}

func resolveHost(evHost, optHost string) string {
	if s := strings.TrimSpace(evHost); s != "" {
		return s
	}
	if s := strings.TrimSpace(optHost); s != "" {
		return s
	}
	return "ouroboros"
}

func resolveProductVer(ver string) string {
	if s := strings.TrimSpace(ver); s != "" {
		return s
	}
	return Version
}

func resolveSigID(ev Event, recType string) string {
	return firstNonEmpty(ev.Rule, ev.RouteKind, recType, "ouroboros_event")
}

func resolveEventName(ev Event, recType string) string {
	if recType == "signal" && strings.TrimSpace(ev.Rule) != "" {
		return "Ouroboros Signal: " + strings.TrimSpace(ev.Rule)
	}
	if strings.TrimSpace(ev.RouteKind) != "" {
		return "Ouroboros Decoy Event: " + strings.TrimSpace(ev.RouteKind)
	}
	if strings.TrimSpace(ev.Rule) != "" {
		return "Ouroboros Event: " + strings.TrimSpace(ev.Rule)
	}
	return "Ouroboros Telemetry Event"
}

func resolveMessage(ev Event, sigID string) string {
	if strings.TrimSpace(ev.Summary) != "" {
		return ev.Summary
	}
	if ev.Method != "" || ev.Path != "" {
		method := firstNonEmpty(ev.Method, "REQ")
		path := firstNonEmpty(ev.Path, "/")
		return fmt.Sprintf("%s %s -> %d (%s)", method, path, ev.Status, sigID)
	}
	return sigID
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func joinNonEmpty(items []string, sep string) string {
	if len(items) == 0 {
		return ""
	}
	var b strings.Builder
	first := true
	for _, item := range items {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		if !first {
			b.WriteString(sep)
		}
		first = false
		b.WriteString(s)
	}
	return b.String()
}

// escapeCEFHeader escapes backslash and pipe, strips NUL bytes, and maps all other
// ASCII control characters to spaces so the CEF header stays single-line and strictly
// preserves 7 unescaped pipe delimiters.
func escapeCEFHeader(s, fallback string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	var b strings.Builder
	b.Grow(len(s))
	hasVisible := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == 0:
			continue
		case c == '\\':
			b.WriteString(`\\`)
			hasVisible = true
		case c == '|':
			b.WriteString(`\|`)
			hasVisible = true
		case c < 0x20 || c == 0x7f:
			b.WriteByte(' ')
		default:
			b.WriteByte(c)
			if c != ' ' {
				hasVisible = true
			}
		}
	}
	if !hasVisible {
		return fallback
	}
	return b.String()
}

// escapeCEFExtValue escapes backslash, equals, CR, and LF, strips NUL bytes, and
// maps remaining ASCII control characters to spaces.
func escapeCEFExtValue(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == 0:
			continue
		case c == '\\':
			b.WriteString(`\\`)
		case c == '=':
			b.WriteString(`\=`)
		case c == '\r':
			b.WriteString(`\r`)
		case c == '\n':
			b.WriteString(`\n`)
		case c < 0x20 || c == 0x7f:
			b.WriteByte(' ')
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// sanitizeSyslogToken restricts a Syslog header token to PRINTUSASCII ([0x21..0x7e])
// and caps its byte length to maxLen, returning fallback if empty.
func sanitizeSyslogToken(s string, maxLen int, fallback string) string {
	var b strings.Builder
	if len(s) < maxLen {
		b.Grow(len(s))
	} else {
		b.Grow(maxLen)
	}
	for i := 0; i < len(s) && b.Len() < maxLen; i++ {
		c := s[i]
		if c >= 0x21 && c <= 0x7e {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return fallback
	}
	return b.String()
}

// escapeSyslogSDParamBounded escapes an RFC 5424 SD-PARAM value (\, ", ]), strips NUL,
// converts remaining ASCII control characters to spaces, and stops on a rune/escape
// boundary before exceeding maxBytes.
func escapeSyslogSDParamBounded(s string, maxBytes int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	var b strings.Builder
	if len(s) < maxBytes {
		b.Grow(len(s))
	} else {
		b.Grow(maxBytes)
	}
	var rbuf [utf8.UTFMax]byte
	for _, r := range s {
		switch {
		case r == 0:
			continue
		case r == '\\':
			if b.Len()+2 > maxBytes {
				return b.String()
			}
			b.WriteString(`\\`)
		case r == '"':
			if b.Len()+2 > maxBytes {
				return b.String()
			}
			b.WriteString(`\"`)
		case r == ']':
			if b.Len()+2 > maxBytes {
				return b.String()
			}
			b.WriteString(`\]`)
		case r < 0x20 || r == 0x7f:
			if b.Len()+1 > maxBytes {
				return b.String()
			}
			b.WriteByte(' ')
		default:
			n := utf8.EncodeRune(rbuf[:], r)
			if b.Len()+n > maxBytes {
				return b.String()
			}
			b.Write(rbuf[:n])
		}
	}
	return b.String()
}

// sanitizeSingleLineUTF8 ensures valid UTF-8, strips NUL bytes, and replaces all
// other ASCII control characters (including CR and LF) with spaces.
func sanitizeSingleLineUTF8(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == 0:
			continue
		case c < 0x20 || c == 0x7f:
			b.WriteByte(' ')
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// sanitizeJSONString ensures valid UTF-8 and strips NUL bytes before JSON encoding.
func sanitizeJSONString(s string) string {
	if s == "" {
		return ""
	}
	s = strings.ToValidUTF8(s, "\uFFFD")
	if strings.IndexByte(s, 0) < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != 0 {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func sanitizeStringSlice(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		clean := sanitizeJSONString(strings.TrimSpace(item))
		if clean != "" {
			out = append(out, clean)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// truncateUTF8String truncates s to at most maxBytes on a valid UTF-8 rune boundary.
func truncateUTF8String(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := 0
	for idx := range s {
		if idx > maxBytes {
			break
		}
		cut = idx
	}
	// Check if the rune starting at cut fits completely within maxBytes.
	if cut < len(s) {
		_, size := utf8.DecodeRuneInString(s[cut:])
		if cut+size <= maxBytes {
			cut += size
		}
	}
	return s[:cut]
}

func truncateUTF8Bytes(b []byte, maxBytes int) []byte {
	if maxBytes <= 0 {
		return []byte{}
	}
	if len(b) <= maxBytes {
		return b
	}
	return []byte(truncateUTF8String(string(b), maxBytes))
}
