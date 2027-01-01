// Package siem implements a pure Go standard-library, zero-dependency
// multi-format SIEM/SOAR telemetry exporter and fail-open asynchronous
// dispatcher for Ouroboros.
//
// It is a Layer-0 leaf package in the import DAG (zero internal/* imports,
// zero external dependencies, zero subprocess execution) supporting CEF,
// RFC 5424 Syslog (with RFC 6587 octet-counting framing), Splunk HEC JSON,
// and Elastic ECS 8.11.0 NDJSON over UDP, TCP, TLS, HTTP(S), and hardened
// local files.
package siem

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	// Version identifies the Ouroboros release version emitted by the SIEM exporter.
	Version = "v8.0.0"

	// FormatNone disables SIEM export.
	FormatNone = ""
	// FormatCEF selects ArcSight Common Event Format (CEF:0).
	FormatCEF = "cef"
	// FormatSyslog selects RFC 5424 Syslog (with RFC 6587 octet counting on stream transports).
	FormatSyslog = "syslog"
	// FormatSplunkHEC selects Splunk HTTP Event Collector JSON format.
	FormatSplunkHEC = "splunk-hec"
	// FormatECS selects Elastic Common Schema (ECS) 8.11.0 NDJSON format.
	FormatECS = "ecs"

	// ECSVersion is the Elastic Common Schema version emitted by EncodeElasticECS.
	ECSVersion = "8.11.0"

	// DefaultQueueSize is the default async dispatcher buffer capacity (clamped to [16..16384]).
	DefaultQueueSize = 1024
	// DefaultSyslogMaxBytes is the hard byte cap for a single RFC 5424 Syslog message.
	DefaultSyslogMaxBytes = 8192
	// DefaultSyslogFacility is local0 (16), yielding PRI = 16*8 + severity.
	DefaultSyslogFacility = 16
	// EnterprisePEN is the RFC 5424 Private Enterprise Number used in STRUCTURED-DATA.
	EnterprisePEN = "32473"

	// MaxTokenBytes is the maximum length of a validated SIEM authentication token.
	MaxTokenBytes = 512
	// MaxTokenFileBytes is the maximum accepted file size for LoadTokenFile.
	MaxTokenFileBytes = 528

	// DefaultHTTPTimeout is the default timeout for HTTP/HTTPS SIEM deliveries.
	DefaultHTTPTimeout = 3 * time.Second
	// DefaultDialTimeout is the default socket dial timeout.
	DefaultDialTimeout = 3 * time.Second
	// DefaultWriteTimeout is the default socket write deadline.
	DefaultWriteTimeout = 3 * time.Second
	// DefaultFlushTimeout is the default bounded drain timeout used by Dispatcher.Close.
	DefaultFlushTimeout = 2 * time.Second

	minQueueSize         = 16
	maxQueueSize         = 16384
	maxHTTPResponseDrain = 4096
)

var (
	// ErrInvalidFormat is returned when a SIEM output format is unrecognized or unsupported.
	ErrInvalidFormat = errors.New("siem: invalid format")
	// ErrInvalidTarget is returned when a SIEM target URL is malformed or uses an unsupported scheme.
	ErrInvalidTarget = errors.New("siem: invalid target URL")
	// ErrInvalidTokenFile is returned when a token or token file violates permission, size, or safety checks.
	ErrInvalidTokenFile = errors.New("siem: invalid token file")
	// ErrClosed is returned when an operation targets a closed dispatcher or transport.
	ErrClosed = errors.New("siem: dispatcher closed")
)

// Event represents a normalized Ouroboros telemetry event or active-defense signal
// ready for SIEM/SOAR serialization and export.
type Event struct {
	RecordType     string    `json:"record_type"` // "event" | "signal"
	EventID        string    `json:"event_id,omitempty"`
	Timestamp      time.Time `json:"timestamp"`      // UTC; zero -> 1970-01-01T00:00:00Z offline, live fills time.Now().UTC()
	Host           string    `json:"host,omitempty"` // default "ouroboros"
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
	Severity       string    `json:"severity,omitempty"`        // info|low|medium|high|critical
	ConfidenceTier string    `json:"confidence_tier,omitempty"` // L1|L2|L3|L4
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

// FormatOptions configures optional metadata used by SIEM formatters.
type FormatOptions struct {
	Host       string // default "ouroboros"
	PID        string // default "-"
	Index      string // optional Splunk HEC index
	Source     string // default "ouroboros"
	SourceType string // default "ouroboros:telemetry"
	ProductVer string // default Version ("v8.0.0")
}

// Config configures an asynchronous fail-open SIEM Dispatcher.
type Config struct {
	Format       string // cef|syslog|splunk-hec|ecs
	TargetURL    string // udp://, tcp://, tls://, http://, https://, file://
	Token        []byte // deep-copied internally, zeroed via clear() on Close
	Index        string
	Host         string
	QueueSize    int
	HTTPClient   *http.Client
	TLSConfig    *tls.Config
	DialTimeout  time.Duration
	WriteTimeout time.Duration
}

// Stats is a lock-free point-in-time snapshot of Dispatcher health and counters.
// It never exposes credentials or raw query strings.
type Stats struct {
	Enabled        bool   `json:"enabled"`
	Format         string `json:"format,omitempty"`
	TargetRedacted string `json:"target_redacted,omitempty"`
	QueueDepth     int    `json:"queue_depth"`
	QueueCapacity  int    `json:"queue_capacity"`
	Delivered      uint64 `json:"delivered"`
	Dropped        uint64 `json:"dropped"`
	Errors         uint64 `json:"errors"`
}

// NormalizeFormat trims surrounding whitespace and lowercases a SIEM format name.
func NormalizeFormat(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

// ValidateFormat checks that s is one of the four supported SIEM formats:
// cef, syslog, splunk-hec, or ecs.
func ValidateFormat(s string) error {
	if strings.ContainsAny(s, "\r\n\x00") {
		return fmt.Errorf("%w: format contains forbidden control character", ErrInvalidFormat)
	}
	switch NormalizeFormat(s) {
	case FormatCEF, FormatSyslog, FormatSplunkHEC, FormatECS:
		return nil
	default:
		return fmt.Errorf("%w: must be one of %q, %q, %q, %q",
			ErrInvalidFormat, FormatCEF, FormatSyslog, FormatSplunkHEC, FormatECS)
	}
}

// ValidateTargetURL validates that raw is a safe, well-formed SIEM target URL
// using one of the supported schemes: udp://, tcp://, tls://, http://, https://, or file://.
// Returned errors never echo raw URL credentials or query strings.
func ValidateTargetURL(raw string) error {
	_, err := parseAndValidateTargetURL(raw)
	return err
}

func parseAndValidateTargetURL(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, fmt.Errorf("%w: target URL is empty", ErrInvalidTarget)
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return nil, fmt.Errorf("%w: target URL contains forbidden control character", ErrInvalidTarget)
		}
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, fmt.Errorf("%w: target URL is blank", ErrInvalidTarget)
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed URL", ErrInvalidTarget)
	}
	if u.Opaque != "" {
		return nil, fmt.Errorf("%w: opaque URLs are not supported", ErrInvalidTarget)
	}

	scheme := strings.ToLower(u.Scheme)
	u.Scheme = scheme

	switch scheme {
	case "udp", "tcp", "tls":
		if u.Host == "" {
			return nil, fmt.Errorf("%w: %s target requires host:port", ErrInvalidTarget, scheme)
		}
		if err := validateRequiredHostPort(u.Host); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidTarget, err)
		}
		if u.Path != "" && u.Path != "/" {
			return nil, fmt.Errorf("%w: %s target must not include a path", ErrInvalidTarget, scheme)
		}
		return u, nil

	case "http", "https":
		if u.Host == "" || u.Hostname() == "" {
			return nil, fmt.Errorf("%w: %s target requires a host", ErrInvalidTarget, scheme)
		}
		if err := validateOptionalHostPort(u.Host); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidTarget, err)
		}
		return u, nil

	case "file":
		if _, err := extractFileTargetPath(u); err != nil {
			return nil, err
		}
		return u, nil

	default:
		return nil, fmt.Errorf("%w: unsupported scheme (expected udp, tcp, tls, http, https, or file)", ErrInvalidTarget)
	}
}

func validateRequiredHostPort(hostPort string) error {
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		return errors.New("invalid host:port")
	}
	if strings.TrimSpace(host) == "" {
		return errors.New("empty host")
	}
	return validatePortNumber(portStr)
}

func validateOptionalHostPort(hostPort string) error {
	if strings.HasPrefix(hostPort, "[") {
		if strings.HasSuffix(hostPort, "]") {
			inner := hostPort[1 : len(hostPort)-1]
			if strings.TrimSpace(inner) == "" {
				return errors.New("empty IPv6 host")
			}
			return nil
		}
		return validateRequiredHostPort(hostPort)
	}
	if strings.Contains(hostPort, ":") {
		return validateRequiredHostPort(hostPort)
	}
	if strings.TrimSpace(hostPort) == "" {
		return errors.New("empty host")
	}
	return nil
}

func validatePortNumber(portStr string) error {
	if len(portStr) == 0 || len(portStr) > 5 {
		return errors.New("invalid port number")
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return errors.New("non-numeric port")
		}
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return errors.New("port out of range 1..65535")
	}
	return nil
}

func extractFileTargetPath(u *url.URL) (string, error) {
	if u.User != nil {
		return "", fmt.Errorf("%w: file target must not include userinfo", ErrInvalidTarget)
	}
	if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
		return "", fmt.Errorf("%w: file target host must be empty or localhost", ErrInvalidTarget)
	}
	if u.Path == "" || u.Path == "/" || strings.HasSuffix(u.Path, "/") {
		return "", fmt.Errorf("%w: file target requires a regular file path", ErrInvalidTarget)
	}
	if strings.ContainsRune(u.Path, 0) {
		return "", fmt.Errorf("%w: file path contains NUL byte", ErrInvalidTarget)
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: file path must not contain parent directory traversal", ErrInvalidTarget)
		}
	}
	return u.Path, nil
}

// RedactTargetURL returns a safe, loggable representation of raw with any
// userinfo, query parameters, and fragments removed so embedded credentials
// or tokens are never echoed.
func RedactTargetURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return "[redacted-invalid-url]"
		}
	}
	u, err := url.Parse(s)
	if err != nil {
		return "[redacted-invalid-url]"
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme == "" || u.Opaque != "" {
		return "[redacted-invalid-url]"
	}
	if scheme == "file" {
		if u.Path == "" {
			return "file://"
		}
		return "file://" + u.Path
	}
	if u.Host == "" {
		return "[redacted-invalid-url]"
	}
	clean := url.URL{
		Scheme: scheme,
		Host:   u.Host,
		Path:   u.Path,
	}
	return clean.String()
}

// LoadTokenFile loads a SIEM authentication token from a regular, non-symlink file.
// On non-Windows platforms it enforces owner-only permissions (mode&0177 == 0, e.g. 0600/0400).
// It defends against TOCTOU symlink swaps via os.Lstat + os.SameFile, caps file size at
// MaxTokenFileBytes, trims at most one optional leading/trailing newline, and requires
// non-empty printable non-whitespace ASCII bytes ([0x21..0x7e]) up to MaxTokenBytes.
func LoadTokenFile(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("%w: token file path is empty", ErrInvalidTokenFile)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidTokenFile, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: token file must not be a symlink", ErrInvalidTokenFile)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: token file must be a regular file", ErrInvalidTokenFile)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0177 != 0 {
		return nil, fmt.Errorf("%w: token file must have owner-only permissions (0600)", ErrInvalidTokenFile)
	}
	if info.Size() > MaxTokenFileBytes {
		return nil, fmt.Errorf("%w: token file exceeds maximum size (%d bytes)", ErrInvalidTokenFile, MaxTokenFileBytes)
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidTokenFile, err)
	}
	defer f.Close()

	opened, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidTokenFile, err)
	}
	if !os.SameFile(info, opened) || !opened.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: token file changed while opening", ErrInvalidTokenFile)
	}
	if runtime.GOOS != "windows" && opened.Mode().Perm()&0177 != 0 {
		return nil, fmt.Errorf("%w: token file must have owner-only permissions (0600)", ErrInvalidTokenFile)
	}
	if opened.Size() > MaxTokenFileBytes {
		return nil, fmt.Errorf("%w: token file exceeds maximum size (%d bytes)", ErrInvalidTokenFile, MaxTokenFileBytes)
	}

	raw, err := io.ReadAll(io.LimitReader(f, MaxTokenFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidTokenFile, err)
	}
	defer clear(raw)

	if len(raw) > MaxTokenFileBytes {
		return nil, fmt.Errorf("%w: token file exceeds maximum size (%d bytes)", ErrInvalidTokenFile, MaxTokenFileBytes)
	}

	tok := trimOuterNewline(raw)
	if err := validateToken(tok); err != nil {
		return nil, err
	}
	out := make([]byte, len(tok))
	copy(out, tok)
	return out, nil
}

func validateToken(tok []byte) error {
	if len(tok) == 0 {
		return fmt.Errorf("%w: token must not be empty", ErrInvalidTokenFile)
	}
	if len(tok) > MaxTokenBytes {
		return fmt.Errorf("%w: token exceeds maximum length (%d bytes)", ErrInvalidTokenFile, MaxTokenBytes)
	}
	for _, b := range tok {
		if b < 0x21 || b > 0x7e {
			return fmt.Errorf("%w: token must contain printable non-whitespace ASCII only", ErrInvalidTokenFile)
		}
	}
	return nil
}

func trimOuterNewline(b []byte) []byte {
	if bytes.HasPrefix(b, []byte("\r\n")) {
		b = b[2:]
	} else if bytes.HasPrefix(b, []byte("\n")) || bytes.HasPrefix(b, []byte("\r")) {
		b = b[1:]
	}
	if bytes.HasSuffix(b, []byte("\r\n")) {
		b = b[:len(b)-2]
	} else if bytes.HasSuffix(b, []byte("\n")) || bytes.HasSuffix(b, []byte("\r")) {
		b = b[:len(b)-1]
	}
	return b
}

func clampQueueSize(n int) int {
	if n <= 0 {
		return DefaultQueueSize
	}
	if n < minQueueSize {
		return minQueueSize
	}
	if n > maxQueueSize {
		return maxQueueSize
	}
	return n
}

func cloneEvent(ev Event) Event {
	if len(ev.MITREIDs) > 0 {
		cp := make([]string, len(ev.MITREIDs))
		copy(cp, ev.MITREIDs)
		ev.MITREIDs = cp
	} else {
		ev.MITREIDs = nil
	}
	if len(ev.Signals) > 0 {
		cp := make([]string, len(ev.Signals))
		copy(cp, ev.Signals)
		ev.Signals = cp
	} else {
		ev.Signals = nil
	}
	return ev
}
