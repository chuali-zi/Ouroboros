// Package forensics implements a pure Go standard-library offline campaign
// forensics, MITRE ATT&CK mapping, ADCR cost-ratio analysis, and deterministic
// SOC report rendering engine for Ouroboros native JSONL and OCSF v1.1.0
// (class_uid 2004) telemetry logs.
package forensics

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// SchemaVersion identifies the Ouroboros offline forensic report JSON schema.
	SchemaVersion = "ouroboros-forensics-v1"

	// MaxLineBytes bounds the maximum accepted single JSONL record size (256 KiB).
	// Lines exceeding MaxLineBytes are safely drained, counted in Summary.ParseErrors,
	// and skipped without aborting the stream.
	MaxLineBytes = 256 << 10

	// MaxCampaigns caps the number of distinct campaigns retained in memory.
	// Overflow campaigns are counted in Summary.CampaignsDropped.
	MaxCampaigns = 4096

	// MaxInputBytes caps the maximum total input stream or file size (256 MiB).
	MaxInputBytes = 256 << 20

	// MaxIOCs caps the total number of distinct normalized IOC entries retained.
	MaxIOCs = 8192

	// MaxTimelinePerCampaign caps the retained chronological timeline entries per campaign.
	MaxTimelinePerCampaign = 256

	maxWorkersPerCampaign = 256
	maxTokensPerCampaign  = 256
	maxVHostsPerCampaign  = 32
	maxHASSHPerCampaign   = 64
	maxJA4PerCampaign     = 64
	maxCanaryPerCampaign  = 64
	maxChainPerCampaign   = 64
	maxWorkerIPs          = 32
	maxWorkerUAs          = 16
	maxWorkerCorrelations = 64
	maxMITREIndicators    = 16
	maxFieldLen           = 256
	maxSummaryLen         = 512
	meterTokenRingCap     = 24
	ocsfClassDetection    = 2004
	epochZeroRFC3339      = "1970-01-01T00:00:00Z"
)

var (
	// ErrInputTooLarge is returned when the input file or stream exceeds MaxInputBytes.
	ErrInputTooLarge = errors.New("forensics: input exceeds maximum size limit")

	// ErrInvalidFile is returned when AnalyzeFile rejects a symlink, non-regular file,
	// empty path, or a file that changed between Lstat and Open.
	ErrInvalidFile = errors.New("forensics: invalid input file")
)

// Report is a deterministic, schema-versioned offline forensic analysis report
// produced from Ouroboros native JSONL and/or OCSF v1.1.0 (class_uid 2004) logs.
type Report struct {
	SchemaVersion string           `json:"schema_version"`
	GeneratedAt   string           `json:"generated_at"`
	Summary       Summary          `json:"summary"`
	MITRE         []MITREMatch     `json:"mitre"`
	Campaigns     []CampaignReport `json:"campaigns"`
	IOCs          []IOCEntry       `json:"iocs"`

	timelineRecords []timelineSourceRecord `json:"-"`
	timelineTotal   int                    `json:"-"`
}

// Summary aggregates top-level ingestion, campaign, protocol, MITRE, and ADCR KPIs.
type Summary struct {
	TotalLines         int            `json:"total_lines"`
	EventsParsed       int            `json:"events_parsed"`
	SignalsParsed      int            `json:"signals_parsed"`
	NativeRecords      int            `json:"native_records"`
	OCSFRecords        int            `json:"ocsf_records"`
	ParseErrors        int            `json:"parse_errors"`
	CampaignsTotal     int            `json:"campaigns_total"`
	CampaignsDropped   int            `json:"campaigns_dropped"`
	WorkersTotal       int            `json:"workers_total"`
	UniqueIPs          int            `json:"unique_ips"`
	TokensObserved     int            `json:"tokens_observed"`
	TokensRedeemed     int            `json:"tokens_redeemed"`
	Correlations       int            `json:"correlations"`
	MaxDepth           int            `json:"max_depth"`
	TotalBytes         uint64         `json:"total_bytes"`
	TotalLatencyMS     uint64         `json:"total_latency_ms"`
	EstClientTokens    uint64         `json:"est_client_tokens"`
	EstADCR            float64        `json:"est_adcr"`
	MITRECount         int            `json:"mitre_count"`
	IOCCount           int            `json:"ioc_count"`
	IOCsDropped        int            `json:"iocs_dropped"`
	FirstSeen          string         `json:"first_seen,omitempty"`
	LastSeen           string         `json:"last_seen,omitempty"`
	Protocols          []string       `json:"protocols"`
	SeverityCounts     map[string]int `json:"severity_counts"`
	RecommendedMaxTier string         `json:"recommended_max_tier"`
	RecommendedAction  string         `json:"recommended_action"`
}

// MITREMatch records a deterministic MITRE ATT&CK technique match observed in telemetry.
type MITREMatch struct {
	TechniqueID string   `json:"technique_id"`
	Name        string   `json:"name"`
	Tactic      string   `json:"tactic"`
	Count       int      `json:"count"`
	CampaignIDs []string `json:"campaign_ids"`
	Indicators  []string `json:"indicators"`
	FirstSeen   string   `json:"first_seen,omitempty"`
	LastSeen    string   `json:"last_seen,omitempty"`
}

// CampaignReport summarizes a single reconstructed adversary campaign with its
// timeline, cross-protocol lateral movement chain, Swarm worker profiles, and ADCR estimate.
type CampaignReport struct {
	CampaignID      string          `json:"campaign_id"`
	FirstSeen       string          `json:"first_seen,omitempty"`
	LastSeen        string          `json:"last_seen,omitempty"`
	DurationMS      int64           `json:"duration_ms"`
	EventCount      int             `json:"event_count"`
	SignalCount     int             `json:"signal_count"`
	MaxDepth        int             `json:"max_depth"`
	MaxSeverity     string          `json:"max_severity"`
	RecommendedTier string          `json:"recommended_tier"`
	Action          string          `json:"action"`
	Correlations    int             `json:"correlations"`
	TokensIssued    int             `json:"tokens_issued"`
	TokensRedeemed  int             `json:"tokens_redeemed"`
	OutboundBytes   uint64          `json:"outbound_bytes"`
	TotalLatencyMS  uint64          `json:"total_latency_ms"`
	EstClientTokens uint64          `json:"est_client_tokens"`
	EstADCR         float64         `json:"est_adcr"`
	Protocols       []string        `json:"protocols"`
	ProtocolChain   []string        `json:"protocol_chain"`
	VHosts          []string        `json:"vhosts,omitempty"`
	Signals         []string        `json:"signals"`
	MITRETechniques []string        `json:"mitre_techniques"`
	HoneyTokens     []string        `json:"honeytokens,omitempty"`
	HASSHs          []string        `json:"hasshs,omitempty"`
	JA4s            []string        `json:"ja4s,omitempty"`
	DNSCanaries     []string        `json:"dns_canaries,omitempty"`
	Workers         []WorkerProfile `json:"workers"`
	Timeline        []TimelineEntry `json:"timeline"`
	TimelineDropped int             `json:"timeline_dropped,omitempty"`
}

// WorkerProfile captures per-worker Swarm attribution and cross-protocol activity.
type WorkerProfile struct {
	WorkerID      string   `json:"worker_id"`
	IPs           []string `json:"ips"`
	UserAgents    []string `json:"user_agents,omitempty"`
	JA4           string   `json:"ja4,omitempty"`
	Protocols     []string `json:"protocols"`
	EventCount    int      `json:"event_count"`
	SignalCount   int      `json:"signal_count"`
	MaxDepth      int      `json:"max_depth"`
	FirstSeen     string   `json:"first_seen,omitempty"`
	LastSeen      string   `json:"last_seen,omitempty"`
	CorrelatedVia []string `json:"correlated_via,omitempty"`
}

// TimelineEntry is a single normalized event or signal entry in a campaign timeline.
type TimelineEntry struct {
	At           string   `json:"at,omitempty"`
	Seq          uint64   `json:"seq,omitempty"`
	Kind         string   `json:"kind"`   // "event" or "signal"
	Source       string   `json:"source"` // "native" or "ocsf"
	WorkerID     string   `json:"worker_id,omitempty"`
	IP           string   `json:"ip,omitempty"`
	JA4          string   `json:"ja4,omitempty"`
	Protocol     string   `json:"protocol,omitempty"`
	Method       string   `json:"method,omitempty"`
	Path         string   `json:"path,omitempty"`
	RouteKind    string   `json:"route_kind,omitempty"`
	Rule         string   `json:"rule,omitempty"`
	Severity     string   `json:"severity,omitempty"`
	Status       int      `json:"status,omitempty"`
	Depth        int      `json:"depth,omitempty"`
	HoneyTokenID string   `json:"honeytoken_id,omitempty"`
	TokenAction  string   `json:"token_action,omitempty"`
	Summary      string   `json:"summary,omitempty"`
	Techniques   []string `json:"techniques,omitempty"`
}

// IOCEntry is a normalized indicator of compromise extracted during offline forensics.
type IOCEntry struct {
	Type            string   `json:"type"` // ipv4, ipv6, hassh, ja4, honeytoken_id, dns_canary
	Value           string   `json:"value"`
	CampaignID      string   `json:"campaign_id"`
	Severity        string   `json:"severity"`
	RecommendedTier string   `json:"recommended_tier"`
	Action          string   `json:"action"`
	FirstSeen       string   `json:"first_seen,omitempty"`
	LastSeen        string   `json:"last_seen,omitempty"`
	Count           int      `json:"count"`
	Protocols       []string `json:"protocols,omitempty"`
	MITRETechniques []string `json:"mitre_techniques,omitempty"`
}

type rawLine struct {
	RecordType  string          `json:"record_type"`
	Event       *rawEvent       `json:"event"`
	Signal      *rawSignal      `json:"signal"`
	ClassUID    int             `json:"class_uid"`
	SeverityID  int             `json:"severity_id"`
	Time        int64           `json:"time"`
	Message     string          `json:"message"`
	FindingInfo *rawOCSFFinding `json:"finding_info"`
	SrcEndpoint *rawOCSFEndp    `json:"src_endpoint"`
	Unmapped    map[string]any  `json:"unmapped"`
}

type rawEvent struct {
	Seq           uint64    `json:"seq"`
	At            time.Time `json:"at"`
	CampaignID    string    `json:"campaign_id"`
	WorkerID      string    `json:"worker_id"`
	IP            string    `json:"ip"`
	UserAgent     string    `json:"user_agent"`
	Method        string    `json:"method"`
	Path          string    `json:"path"`
	Query         string    `json:"query"`
	VHost         string    `json:"vhost"`
	JA4           string    `json:"ja4"`
	EpochLag      int       `json:"epoch_lag"`
	PayloadSample string    `json:"payload_sample"`
	HoneyTokenID  string    `json:"honeytoken_id"`
	TokenAction   string    `json:"token_action"`
	TokenChannel  string    `json:"token_channel"`
	Channel       string    `json:"channel"`
	RouteKind     string    `json:"route_kind"`
	ResourceID    string    `json:"resource_id"`
	Depth         int       `json:"depth"`
	Status        int       `json:"status"`
	LatencyMS     int64     `json:"latency_ms"`
	Bytes         int       `json:"bytes"`
	Signals       []string  `json:"signals"`
}

type rawEvidencePoint struct {
	Step     int    `json:"step"`
	WorkerID string `json:"worker_id"`
	Action   string `json:"action"`
	Object   string `json:"object"`
}

type rawSignal struct {
	Seq          uint64             `json:"seq"`
	EventSeq     uint64             `json:"event_seq"`
	At           time.Time          `json:"at"`
	CampaignID   string             `json:"campaign_id"`
	WorkerID     string             `json:"worker_id"`
	IP           string             `json:"ip"`
	Rule         string             `json:"rule"`
	Severity     string             `json:"severity"`
	Summary      string             `json:"summary"`
	HoneyTokenID string             `json:"honeytoken_id"`
	TokenChannel string             `json:"token_channel"`
	Channel      string             `json:"channel"`
	Depth        int                `json:"depth"`
	ElapsedMS    int64              `json:"elapsed_ms"`
	Evidence     []rawEvidencePoint `json:"evidence"`
}

type rawOCSFFinding struct {
	UID         string   `json:"uid"`
	Title       string   `json:"title"`
	Types       []string `json:"types"`
	CreatedTime int64    `json:"created_time"`
}

type rawOCSFEndp struct {
	IP string `json:"ip"`
}

// normalizedRecord is the unified internal representation of native and OCSF records.
type normalizedRecord struct {
	kind                 string // "event" or "signal"
	source               string // "native" or "ocsf"
	seq                  uint64
	eventSeq             uint64
	at                   time.Time
	campaignID           string
	workerID             string
	ip                   string
	userAgent            string
	method               string
	path                 string
	vhost                string
	ja4                  string
	payloadSample        string
	honeyTokenID         string
	tokenAction          string
	tokenChannel         string
	evidenceOriginWorker string
	routeKind            string
	resourceID           string
	rule                 string
	severity             string
	summary              string
	depth                int
	status               int
	latencyMS            int64
	bytes                int
	extraSignals         []string
	extraPaths           []string
}

type mitreSpec struct {
	id        string
	name      string
	tactic    string
	tacticTag string
	techTag   string
}

var mitreCatalog = []mitreSpec{
	{
		id:        "T1595",
		name:      "Active Scanning",
		tactic:    "Reconnaissance",
		tacticTag: "attack.reconnaissance",
		techTag:   "attack.t1595",
	},
	{
		id:        "T1552.001",
		name:      "Unsecured Credentials: Credentials In Files",
		tactic:    "Credential Access",
		tacticTag: "attack.credential_access",
		techTag:   "attack.t1552.001",
	},
	{
		id:        "T1552.005",
		name:      "Unsecured Credentials: Cloud Instance Metadata API",
		tactic:    "Credential Access",
		tacticTag: "attack.credential_access",
		techTag:   "attack.t1552.005",
	},
	{
		id:        "T1078",
		name:      "Valid Accounts",
		tactic:    "Initial Access",
		tacticTag: "attack.initial_access",
		techTag:   "attack.t1078",
	},
	{
		id:        "T1021.004",
		name:      "Remote Services: SSH",
		tactic:    "Lateral Movement",
		tacticTag: "attack.lateral_movement",
		techTag:   "attack.t1021.004",
	},
	{
		id:        "T1048.003",
		name:      "Exfiltration Over Alternative Protocol: Unencrypted Non-C2 Protocol",
		tactic:    "Exfiltration",
		tacticTag: "attack.exfiltration",
		techTag:   "attack.t1048.003",
	},
	{
		id:        "T1213",
		name:      "Data from Information Repositories",
		tactic:    "Collection",
		tacticTag: "attack.collection",
		techTag:   "attack.t1213",
	},
	{
		id:        "T1190",
		name:      "Exploit Public-Facing Application",
		tactic:    "Initial Access",
		tacticTag: "attack.initial_access",
		techTag:   "attack.t1190",
	},
	{
		id:        "T1592",
		name:      "Gather Victim Host Information",
		tactic:    "Reconnaissance",
		tacticTag: "attack.reconnaissance",
		techTag:   "attack.t1592",
	},
	{
		id:        "T1071.003",
		name:      "Application Layer Protocol: Mail Protocols",
		tactic:    "Command and Control",
		tacticTag: "attack.command_and_control",
		techTag:   "attack.t1071.003",
	},
	{
		id:        "T1610",
		name:      "Deploy Container",
		tactic:    "Execution",
		tacticTag: "attack.execution",
		techTag:   "attack.t1610",
	},
	{
		id:        "T1087.002",
		name:      "Account Discovery: Domain Account",
		tactic:    "Discovery",
		tacticTag: "attack.discovery",
		techTag:   "attack.t1087.002",
	},
	{
		id:        "T1555.006",
		name:      "Credentials from Password Stores: Cloud Secrets Management Stores",
		tactic:    "Credential Access",
		tacticTag: "attack.credential_access",
		techTag:   "attack.t1555.006",
	},
	{
		id:        "T1530",
		name:      "Data from Cloud Storage",
		tactic:    "Collection",
		tacticTag: "attack.collection",
		techTag:   "attack.t1530",
	},
}

var mitreByID = func() map[string]mitreSpec {
	m := make(map[string]mitreSpec, len(mitreCatalog))
	for _, s := range mitreCatalog {
		m[s.id] = s
	}
	return m
}()

// canonicalProtocolLabels defines the 31 canonical Ouroboros protocol IDs and
// their human-readable display labels (aligned with console Attack Graph & Timeline).
var canonicalProtocolLabels = map[string]string{
	"vault":         "HashiCorp Vault",
	"consul":        "HashiCorp Consul",
	"etcd":          "etcd v3",
	"search":        "Search / ES",
	"container_api": "Docker / OCI",
	"registry":      "OCI Registry v2",
	"ldap":          "LDAPv3",
	"memcached":     "Memcached",
	"amqp":          "AMQP / RabbitMQ",
	"grpc":          "gRPC / HTTP/2",
	"mqtt":          "MQTT 3.1.1 IoT",
	"socks5":        "SOCKS5 Pivot",
	"mongodb":       "MongoDB Wire",
	"kafka":         "Kafka Broker",
	"nats":          "NATS Messaging",
	"modbus":        "Modbus-TCP ICS/OT",
	"agent_trap":    "AI Agent Trap",
	"mysql":         "MySQL v10",
	"postgres":      "PostgreSQL",
	"redis":         "Redis RESP",
	"smtp":          "SMTP / ESMTP",
	"dns":           "DNS OOB",
	"ssh":           "SSH / HASSH",
	"graphql":       "GraphQL",
	"mcp":           "MCP JSON-RPC",
	"websocket":     "WebSocket",
	"ai_gateway":    "AI Gateway",
	"git":           "Git Labyrinth",
	"s3":            "S3 Labyrinth",
	"canary":        "Canary Decoy",
	"http":          "HTTP / REST",
}

// ProtocolLabel returns the canonical display label for a normalized protocol ID,
// falling back to the raw identifier when unrecognized.
func ProtocolLabel(proto string) string {
	key := strings.ToLower(strings.TrimSpace(proto))
	if label, ok := canonicalProtocolLabels[key]; ok {
		return label
	}
	return proto
}

type mitreAccum struct {
	spec       mitreSpec
	count      int
	campaigns  map[string]bool
	indicators map[string]bool
	firstSeen  time.Time
	lastSeen   time.Time
}

type workerAccum struct {
	id            string
	ips           map[string]bool
	userAgents    map[string]bool
	ja4           string
	protocols     map[string]bool
	correlatedVia map[string]bool
	eventCount    int
	signalCount   int
	maxDepth      int
	firstSeen     time.Time
	lastSeen      time.Time
}

type timelineItem struct {
	at    time.Time
	order uint64
	entry TimelineEntry
}

type campaignAccum struct {
	id              string
	firstSeen       time.Time
	lastSeen        time.Time
	eventCount      int
	signalCount     int
	maxDepth        int
	maxSeverity     string
	maxTier         string
	correlations    int
	tokensIssued    int
	tokensRedeemed  int
	outboundBytes   uint64
	totalLatencyMS  uint64
	estClientTokens uint64
	hasProbe        bool
	meterRing       [meterTokenRingCap]uint32
	meterRingPos    uint8
	meterRingLen    uint8
	protocols       map[string]bool
	protocolChain   []string
	vhosts          map[string]bool
	signals         map[string]bool
	mitre           map[string]bool
	tokens          map[string]bool
	tokenOrigin     map[string]string // tokenID -> origin worker/ip
	hasshs          map[string]bool
	ja4s            map[string]bool
	canaries        map[string]bool
	workers         map[string]*workerAccum
	timeline        []timelineItem
	timelineDropped int
}

type iocAccum struct {
	iocType    string
	value      string
	campaignID string
	severity   string
	tier       string
	firstSeen  time.Time
	lastSeen   time.Time
	count      int
	protocols  map[string]bool
	mitre      map[string]bool
}

type analyzer struct {
	totalLines       int
	eventsParsed     int
	signalsParsed    int
	nativeRecords    int
	ocsfRecords      int
	parseErrors      int
	campaignsDropped int
	iocsDropped      int
	orderSeq         uint64

	firstSeen time.Time
	lastSeen  time.Time

	protocols      map[string]bool
	uniqueIPs      map[string]bool
	tokensObserved map[string]bool
	severityCounts map[string]int

	campaigns        map[string]*campaignAccum
	droppedCampaigns map[string]bool
	mitre            map[string]*mitreAccum
	iocs             map[string]*iocAccum
	droppedIOCs      map[string]bool

	timelineRecords []timelineSourceRecord
	timelineTotal   int
}

func newAnalyzer() *analyzer {
	return &analyzer{
		protocols:        make(map[string]bool),
		uniqueIPs:        make(map[string]bool),
		tokensObserved:   make(map[string]bool),
		severityCounts:   make(map[string]int),
		campaigns:        make(map[string]*campaignAccum),
		droppedCampaigns: make(map[string]bool),
		mitre:            make(map[string]*mitreAccum),
		iocs:             make(map[string]*iocAccum),
		droppedIOCs:      make(map[string]bool),
	}
}

// AnalyzeFile safely opens a regular, non-symlink JSONL/OCSF telemetry file
// within MaxInputBytes (using Lstat + SameFile TOCTOU checks) and produces a
// deterministic offline forensic Report.
func AnalyzeFile(path string) (*Report, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: empty path", ErrInvalidFile)
	}
	info, err := os.Lstat(trimmed)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: symbolic links are rejected", ErrInvalidFile)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: expected a regular file", ErrInvalidFile)
	}
	if info.Size() > MaxInputBytes {
		return nil, fmt.Errorf("%w: file size %d exceeds %d bytes", ErrInputTooLarge, info.Size(), MaxInputBytes)
	}

	f, err := os.Open(trimmed)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, opened) || !opened.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: input changed while opening", ErrInvalidFile)
	}
	if opened.Size() > MaxInputBytes {
		return nil, fmt.Errorf("%w: file size %d exceeds %d bytes", ErrInputTooLarge, opened.Size(), MaxInputBytes)
	}

	return Analyze(f)
}

// Analyze streams native Ouroboros JSONL and/or OCSF v1.1.0 (class_uid 2004)
// JSONL records from r and produces a 100% deterministic offline forensic Report.
// Lines exceeding MaxLineBytes or failing JSON/schema parsing are skipped and
// tallied in Summary.ParseErrors without interrupting the stream.
func Analyze(r io.Reader) (*Report, error) {
	if r == nil {
		return nil, errors.New("forensics: nil reader")
	}

	br := bufio.NewReaderSize(r, 64<<10)
	az := newAnalyzer()
	var totalBytes int64
	lineBuf := make([]byte, 0, 4096)

	for {
		line, oversized, eof, err := readBoundedLine(br, lineBuf[:0], &totalBytes)
		if err != nil {
			return nil, err
		}
		if oversized {
			az.totalLines++
			az.parseErrors++
		} else if len(line) > 0 {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				az.totalLines++
				az.ingestLine(trimmed)
			}
		}
		if eof {
			break
		}
	}

	return az.buildReport(), nil
}

// readBoundedLine reads one line terminated by '\n' or EOF while enforcing both
// MaxLineBytes (per-line skip) and MaxInputBytes (hard stream abort).
func readBoundedLine(br *bufio.Reader, buf []byte, totalBytes *int64) (line []byte, oversized bool, eof bool, err error) {
	for {
		chunk, rerr := br.ReadSlice('\n')
		*totalBytes += int64(len(chunk))
		if *totalBytes > MaxInputBytes {
			return nil, false, false, fmt.Errorf("%w: stream exceeded %d bytes", ErrInputTooLarge, MaxInputBytes)
		}

		if !oversized {
			if len(buf)+len(chunk) > MaxLineBytes {
				if (rerr == nil || errors.Is(rerr, io.EOF)) && len(buf)+len(chunk) <= MaxLineBytes+2 {
					combined := append(buf, chunk...)
					trimmed := trimTrailingCRLF(combined)
					if len(trimmed) <= MaxLineBytes {
						return trimmed, false, errors.Is(rerr, io.EOF), nil
					}
				}
				oversized = true
				buf = buf[:0]
			} else {
				buf = append(buf, chunk...)
			}
		}

		switch {
		case rerr == nil:
			if oversized {
				return nil, true, false, nil
			}
			return trimTrailingCRLF(buf), false, false, nil
		case errors.Is(rerr, bufio.ErrBufferFull):
			continue
		case errors.Is(rerr, io.EOF):
			if oversized {
				return nil, true, true, nil
			}
			if len(buf) == 0 {
				return nil, false, true, nil
			}
			return trimTrailingCRLF(buf), false, true, nil
		default:
			return nil, false, false, rerr
		}
	}
}

func trimTrailingCRLF(b []byte) []byte {
	if len(b) > 0 && b[len(b)-1] == '\n' {
		b = b[:len(b)-1]
	}
	if len(b) > 0 && b[len(b)-1] == '\r' {
		b = b[:len(b)-1]
	}
	return b
}

func (az *analyzer) ingestLine(line []byte) {
	if len(line) == 0 || line[0] != '{' {
		az.parseErrors++
		return
	}
	var raw rawLine
	if err := json.Unmarshal(line, &raw); err != nil {
		az.parseErrors++
		return
	}

	rec, ok := normalizeRawLine(&raw)
	if !ok {
		az.parseErrors++
		return
	}

	az.ingestRecord(rec)
}

func normalizeRawLine(raw *rawLine) (normalizedRecord, bool) {
	if raw == nil {
		return normalizedRecord{}, false
	}

	// 1. Native Ouroboros JSONL event.
	if raw.RecordType == "event" {
		if raw.Event == nil {
			return normalizedRecord{}, false
		}
		ev := raw.Event
		payloadSample := cleanField(ev.PayloadSample, maxSummaryLen)
		tokChan := normalizeChannelName(ev.TokenChannel)
		if tokChan == "" {
			tokChan = normalizeChannelName(ev.Channel)
		}
		if tokChan == "" {
			tokChan = extractChannelFromText(payloadSample)
		}
		rec := normalizedRecord{
			kind:          "event",
			source:        "native",
			seq:           ev.Seq,
			at:            clampTime(ev.At),
			campaignID:    cleanField(ev.CampaignID, maxFieldLen),
			workerID:      cleanField(ev.WorkerID, maxFieldLen),
			ip:            cleanField(ev.IP, 64),
			userAgent:     cleanField(ev.UserAgent, maxFieldLen),
			method:        strings.ToUpper(cleanField(ev.Method, 32)),
			path:          cleanField(ev.Path, maxFieldLen),
			vhost:         cleanField(ev.VHost, maxFieldLen),
			ja4:           cleanField(ev.JA4, 64),
			payloadSample: payloadSample,
			honeyTokenID:  cleanField(ev.HoneyTokenID, maxFieldLen),
			tokenAction:   strings.ToLower(cleanField(ev.TokenAction, 32)),
			tokenChannel:  tokChan,
			routeKind:     cleanField(ev.RouteKind, maxFieldLen),
			resourceID:    cleanField(ev.ResourceID, maxFieldLen),
			severity:      "info",
			depth:         clampInt(ev.Depth, 1_000_000),
			status:        clampInt(ev.Status, 999),
			latencyMS:     clampInt64(ev.LatencyMS, 86_400_000*365),
			bytes:         clampInt(ev.Bytes, 1<<30),
		}
		if len(ev.Signals) > 0 {
			rec.extraSignals = make([]string, 0, min(len(ev.Signals), 16))
			for _, s := range ev.Signals {
				if cs := cleanField(s, 64); cs != "" {
					rec.extraSignals = append(rec.extraSignals, cs)
				}
				if len(rec.extraSignals) >= 16 {
					break
				}
			}
		}
		return rec, true
	}

	// 2. Native Ouroboros JSONL signal.
	if raw.RecordType == "signal" {
		if raw.Signal == nil {
			return normalizedRecord{}, false
		}
		sig := raw.Signal
		summary := cleanField(sig.Summary, maxSummaryLen)
		tokChan := normalizeChannelName(sig.TokenChannel)
		if tokChan == "" {
			tokChan = normalizeChannelName(sig.Channel)
		}
		if tokChan == "" {
			tokChan = extractChannelFromText(summary)
		}
		rec := normalizedRecord{
			kind:         "signal",
			source:       "native",
			seq:          sig.Seq,
			eventSeq:     sig.EventSeq,
			at:           clampTime(sig.At),
			campaignID:   cleanField(sig.CampaignID, maxFieldLen),
			workerID:     cleanField(sig.WorkerID, maxFieldLen),
			ip:           cleanField(sig.IP, 64),
			rule:         cleanField(sig.Rule, 64),
			severity:     normalizeSeverity(sig.Severity, sig.Rule),
			summary:      summary,
			honeyTokenID: cleanField(sig.HoneyTokenID, maxFieldLen),
			tokenChannel: tokChan,
			depth:        clampInt(sig.Depth, 1_000_000),
		}
		for _, evp := range sig.Evidence {
			if rec.evidenceOriginWorker == "" && strings.EqualFold(strings.TrimSpace(evp.Action), "honeytoken_issued") {
				if ow := cleanField(evp.WorkerID, maxFieldLen); ow != "" {
					rec.evidenceOriginWorker = ow
				}
			}
			obj := cleanField(evp.Object, maxFieldLen)
			if obj == "" {
				continue
			}
			if rec.path == "" && strings.HasPrefix(obj, "/") {
				rec.path = obj
			}
			if len(rec.extraPaths) < 8 {
				rec.extraPaths = append(rec.extraPaths, obj)
			}
		}
		return rec, true
	}

	// 3. OCSF v1.1.0 Detection Finding (class_uid == 2004).
	if raw.ClassUID == ocsfClassDetection {
		return normalizeOCSF(raw), true
	}

	return normalizedRecord{}, false
}

func normalizeOCSF(raw *rawLine) normalizedRecord {
	u := raw.Unmapped
	uid := ""
	title := ""
	var findingType string
	var createdMS int64
	if raw.FindingInfo != nil {
		uid = cleanField(raw.FindingInfo.UID, maxFieldLen)
		title = cleanField(raw.FindingInfo.Title, maxFieldLen)
		createdMS = raw.FindingInfo.CreatedTime
		if len(raw.FindingInfo.Types) > 0 {
			findingType = cleanField(raw.FindingInfo.Types[0], maxFieldLen)
		}
	}

	tsMS := raw.Time
	if tsMS == 0 {
		tsMS = createdMS
	}
	at := ocsfTime(tsMS)

	recType := strings.ToLower(unmappedString(u, "record_type"))
	rule := cleanField(unmappedString(u, "rule"), maxFieldLen)
	if recType != "event" && recType != "signal" {
		if strings.HasPrefix(uid, "sig-") || isSignalRule(rule) || isSignalRule(title) || raw.SeverityID >= 2 {
			recType = "signal"
		} else {
			recType = "event"
		}
	}

	ip := ""
	if raw.SrcEndpoint != nil {
		ip = cleanField(raw.SrcEndpoint.IP, 64)
	}
	if ip == "" {
		ip = cleanField(unmappedString(u, "ip"), 64)
	}

	cid := cleanField(unmappedString(u, "campaign_id"), maxFieldLen)
	seq := uint64(0)
	if uidCid, uidSeq := parseOCSFUID(uid); uidCid != "" || uidSeq > 0 {
		if cid == "" {
			cid = cleanField(uidCid, maxFieldLen)
		}
		seq = uidSeq
	}
	eventSeq := uint64(0)
	if evSeqInt := unmappedInt(u, "event_seq"); evSeqInt > 0 {
		eventSeq = uint64(evSeqInt)
	}
	summary := cleanField(raw.Message, maxSummaryLen)
	payloadSample := cleanField(unmappedString(u, "payload_sample"), maxSummaryLen)
	tokChan := normalizeChannelName(unmappedString(u, "token_channel"))
	if tokChan == "" {
		tokChan = normalizeChannelName(unmappedString(u, "channel"))
	}
	if tokChan == "" {
		tokChan = extractChannelFromText(summary)
	}
	if tokChan == "" {
		tokChan = extractChannelFromText(payloadSample)
	}

	rec := normalizedRecord{
		kind:          recType,
		source:        "ocsf",
		seq:           seq,
		eventSeq:      eventSeq,
		at:            at,
		campaignID:    cid,
		workerID:      cleanField(unmappedString(u, "worker_id"), maxFieldLen),
		ip:            ip,
		userAgent:     cleanField(unmappedString(u, "user_agent"), maxFieldLen),
		method:        strings.ToUpper(cleanField(unmappedString(u, "method"), 32)),
		path:          cleanField(unmappedString(u, "path"), maxFieldLen),
		vhost:         cleanField(unmappedString(u, "vhost"), maxFieldLen),
		ja4:           cleanField(unmappedString(u, "ja4"), 64),
		payloadSample: payloadSample,
		honeyTokenID:  cleanField(unmappedString(u, "honeytoken_id"), maxFieldLen),
		tokenAction:   strings.ToLower(cleanField(unmappedString(u, "token_action"), 32)),
		tokenChannel:  tokChan,
		resourceID:    cleanField(unmappedString(u, "resource_id"), maxFieldLen),
		depth:         clampInt(unmappedInt(u, "depth"), 1_000_000),
		status:        clampInt(unmappedInt(u, "status"), 999),
		latencyMS:     clampInt64(int64(unmappedInt(u, "latency_ms")), 86_400_000*365),
		bytes:         clampInt(unmappedInt(u, "bytes"), 1<<30),
		summary:       summary,
	}

	// Preserve extra OCSF indicators (e.g., hassh / qname) if carried in unmapped.
	if h := cleanField(unmappedString(u, "hassh"), 64); h != "" && rec.resourceID == "" {
		rec.resourceID = h
	}
	if q := cleanField(unmappedString(u, "qname"), maxFieldLen); q != "" && !strings.Contains(rec.payloadSample, "qname=") {
		if rec.payloadSample != "" {
			rec.payloadSample += " "
		}
		rec.payloadSample += "qname=" + q
	}

	if recType == "event" {
		rk := cleanField(unmappedString(u, "route_kind"), maxFieldLen)
		if rk == "" {
			rk = rule
		}
		if rk == "" {
			rk = findingType
		}
		if rk == "" && strings.HasPrefix(title, "Ouroboros Decoy Event: ") {
			rk = strings.TrimSpace(strings.TrimPrefix(title, "Ouroboros Decoy Event: "))
		}
		rec.routeKind = rk
		sev := strings.ToLower(cleanField(unmappedString(u, "severity"), 32))
		if sev == "" {
			sev = ocsfSeverityName(raw.SeverityID)
		}
		rec.severity = sev
	} else {
		if rule == "" {
			rule = title
		}
		if rule == "" {
			rule = findingType
		}
		rec.rule = rule
		sev := unmappedString(u, "severity")
		if sev == "" {
			sev = ocsfSeverityName(raw.SeverityID)
		}
		rec.severity = normalizeSeverity(sev, rec.rule)
	}

	return rec
}

func (az *analyzer) ingestRecord(rec normalizedRecord) {
	az.orderSeq++

	if rec.source == "ocsf" {
		az.ocsfRecords++
	} else {
		az.nativeRecords++
	}
	if rec.kind == "signal" {
		az.signalsParsed++
	} else {
		az.eventsParsed++
	}

	if !rec.at.IsZero() {
		if az.firstSeen.IsZero() || rec.at.Before(az.firstSeen) {
			az.firstSeen = rec.at
		}
		if az.lastSeen.IsZero() || rec.at.After(az.lastSeen) {
			az.lastSeen = rec.at
		}
	}

	if rec.severity != "" {
		az.severityCounts[rec.severity]++
	}

	ipType, canonicalIP, hasValidIP := classifyIP(rec.ip)
	if hasValidIP {
		rec.ip = canonicalIP
		az.uniqueIPs[canonicalIP] = true
	}

	proto := inferProtocol(rec)
	if proto != "" {
		az.protocols[proto] = true
	}

	cid := rec.campaignID
	if cid == "" {
		cid = "unattributed"
	}

	// Deterministic MITRE ATT&CK matching (runs even before campaign cap check so
	// techniques remain consistent with observed records, unless campaign dropped).
	camp, tracked := az.getOrCreateCampaign(cid)
	if !tracked {
		return
	}

	matches := matchMITRE(rec)
	techIDs := make([]string, 0, len(matches))
	for _, m := range matches {
		techIDs = append(techIDs, m.id)
		camp.mitre[m.id] = true
		az.recordMITRE(m.id, cid, m.indicator, rec.at)
	}

	// Update campaign timestamps and counters.
	if !rec.at.IsZero() {
		if camp.firstSeen.IsZero() || rec.at.Before(camp.firstSeen) {
			camp.firstSeen = rec.at
		}
		if camp.lastSeen.IsZero() || rec.at.After(camp.lastSeen) {
			camp.lastSeen = rec.at
		}
	}
	if rec.depth > camp.maxDepth {
		camp.maxDepth = rec.depth
	}
	if proto != "" {
		camp.protocols[proto] = true
		if len(camp.protocolChain) == 0 || camp.protocolChain[len(camp.protocolChain)-1] != proto {
			if len(camp.protocolChain) < maxChainPerCampaign {
				camp.protocolChain = append(camp.protocolChain, proto)
			}
		}
	}
	if rec.vhost != "" && len(camp.vhosts) < maxVHostsPerCampaign {
		camp.vhosts[rec.vhost] = true
	}
	if rec.ja4 != "" && len(camp.ja4s) < maxJA4PerCampaign {
		camp.ja4s[rec.ja4] = true
	}

	// Worker attribution & Swarm correlation tracking.
	wid := rec.workerID
	if wid == "" {
		if hasValidIP {
			wid = "ip:" + canonicalIP
		} else {
			wid = "unknown"
		}
	}
	w := camp.getOrCreateWorker(wid)
	if w != nil {
		if hasValidIP && len(w.ips) < maxWorkerIPs {
			w.ips[canonicalIP] = true
		}
		if rec.userAgent != "" && len(w.userAgents) < maxWorkerUAs {
			w.userAgents[rec.userAgent] = true
		}
		if rec.ja4 != "" && (w.ja4 == "" || rec.ja4 < w.ja4) {
			w.ja4 = rec.ja4
		}
		if proto != "" {
			w.protocols[proto] = true
		}
		if rec.depth > w.maxDepth {
			w.maxDepth = rec.depth
		}
		if !rec.at.IsZero() {
			if w.firstSeen.IsZero() || rec.at.Before(w.firstSeen) {
				w.firstSeen = rec.at
			}
			if w.lastSeen.IsZero() || rec.at.After(w.lastSeen) {
				w.lastSeen = rec.at
			}
		}
		if rec.kind == "signal" {
			w.signalCount++
		} else {
			w.eventCount++
		}
	}

	// Token tracking & cross-worker correlation inference.
	if rec.honeyTokenID != "" {
		az.tokensObserved[rec.honeyTokenID] = true
		if len(camp.tokens) < maxTokensPerCampaign {
			camp.tokens[rec.honeyTokenID] = true
		}
		switch rec.tokenAction {
		case "issued":
			camp.tokensIssued++
			if _, exists := camp.tokenOrigin[rec.honeyTokenID]; !exists && len(camp.tokenOrigin) < maxTokensPerCampaign {
				camp.tokenOrigin[rec.honeyTokenID] = wid
			}
		case "redeemed":
			camp.tokensRedeemed++
			if origin, exists := camp.tokenOrigin[rec.honeyTokenID]; exists && origin != wid {
				if w != nil && len(w.correlatedVia) < maxWorkerCorrelations {
					w.correlatedVia[rec.honeyTokenID] = true
				}
			}
		case "invalid":
			camp.hasProbe = true
		}
	}

	if rec.kind == "event" {
		camp.eventCount++
		camp.outboundBytes += uint64(rec.bytes)
		camp.totalLatencyMS += uint64(rec.latencyMS)
		camp.estClientTokens += camp.recordCompoundTokens(rec.bytes)

		if isProbeEvent(rec) {
			camp.hasProbe = true
		}
		for _, sigRule := range rec.extraSignals {
			camp.signals[sigRule] = true
			camp.promoteSeverity(ruleSeverity(sigRule))
			camp.promoteTier(ruleConfidenceTier(sigRule))
		}
	} else {
		camp.signalCount++
		if rec.rule != "" {
			camp.signals[rec.rule] = true
			camp.promoteSeverity(ruleSeverity(rec.rule))
			camp.promoteTier(ruleConfidenceTier(rec.rule))
			if rec.rule == "multi_worker_correlation" {
				camp.correlations++
				if w != nil && rec.honeyTokenID != "" && len(w.correlatedVia) < maxWorkerCorrelations {
					w.correlatedVia[rec.honeyTokenID] = true
				}
			}
			if rec.rule == "exploit_probe_captured" {
				camp.hasProbe = true
			}
			if rec.rule == "honeytoken_redeemed" && camp.tokensRedeemed == 0 {
				camp.tokensRedeemed++
			}
			if rec.rule == "honeytoken_issued" && camp.tokensIssued == 0 {
				camp.tokensIssued++
			}
		}
		camp.promoteSeverity(rec.severity)
	}

	// Extract campaign-level SSH HASSH and DNS OOB canaries.
	var hassh, canary string
	if rec.routeKind == "ssh_decoy" || rec.method == "SSH" || strings.HasPrefix(strings.ToLower(rec.path), "/ssh/") {
		if h := extractHASSH(rec); h != "" {
			hassh = h
			if len(camp.hasshs) < maxHASSHPerCampaign {
				camp.hasshs[h] = true
			}
		}
	}
	if rec.routeKind == "dns_decoy" || rec.method == "DNS" || strings.HasPrefix(strings.ToLower(rec.path), "/dns/") {
		if q := extractDNSCanary(rec); q != "" {
			canary = q
			if len(camp.canaries) < maxCanaryPerCampaign {
				camp.canaries[q] = true
			}
		}
	}

	// Record IOCs (bounded to MaxIOCs).
	if hasValidIP {
		az.upsertIOC(ipType, canonicalIP, cid, rec.at, proto, techIDs)
	}
	if rec.honeyTokenID != "" {
		az.upsertIOC("honeytoken_id", rec.honeyTokenID, cid, rec.at, proto, techIDs)
	}
	if hassh != "" {
		az.upsertIOC("hassh", hassh, cid, rec.at, "ssh", techIDs)
	}
	if rec.ja4 != "" {
		ja4Proto := proto
		if ja4Proto == "" {
			ja4Proto = "tls"
		}
		az.upsertIOC("ja4", rec.ja4, cid, rec.at, ja4Proto, techIDs)
	}
	if canary != "" {
		az.upsertIOC("dns_canary", canary, cid, rec.at, "dns", techIDs)
	}

	// Append bounded timeline entry.
	if len(camp.timeline) < MaxTimelinePerCampaign {
		entry := TimelineEntry{
			At:           formatTimeOrEmpty(rec.at),
			Seq:          rec.seq,
			Kind:         rec.kind,
			Source:       rec.source,
			WorkerID:     wid,
			IP:           rec.ip,
			JA4:          rec.ja4,
			Protocol:     proto,
			Method:       rec.method,
			Path:         rec.path,
			RouteKind:    rec.routeKind,
			Rule:         rec.rule,
			Severity:     rec.severity,
			Status:       rec.status,
			Depth:        rec.depth,
			HoneyTokenID: rec.honeyTokenID,
			TokenAction:  rec.tokenAction,
			Summary:      rec.summary,
			Techniques:   techIDs,
		}
		camp.timeline = append(camp.timeline, timelineItem{
			at:    rec.at,
			order: az.orderSeq,
			entry: entry,
		})
	} else {
		camp.timelineDropped++
	}

	az.timelineTotal++
	if len(az.timelineRecords) < maxTimelineSourceRecords {
		az.timelineRecords = append(az.timelineRecords, timelineSourceRecord{
			order:                az.orderSeq,
			seq:                  rec.seq,
			eventSeq:             rec.eventSeq,
			at:                   rec.at,
			kind:                 rec.kind,
			campaignID:           cid,
			workerID:             wid,
			ip:                   rec.ip,
			protocol:             proto,
			method:               rec.method,
			path:                 rec.path,
			routeKind:            rec.routeKind,
			rule:                 rec.rule,
			severity:             rec.severity,
			status:               rec.status,
			depth:                rec.depth,
			honeyTokenID:         rec.honeyTokenID,
			tokenAction:          rec.tokenAction,
			tokenChannel:         rec.tokenChannel,
			evidenceOriginWorker: rec.evidenceOriginWorker,
			summary:              rec.summary,
			techniques:           techIDs,
			extraSignals:         rec.extraSignals,
			isProbe:              isProbeEvent(rec),
			hasCorrelationSignal: rec.rule == "multi_worker_correlation" || slices.Contains(rec.extraSignals, "multi_worker_correlation"),
			summarySevRank:       severityRank(rec.severity),
		})
	}
}

func (az *analyzer) getOrCreateCampaign(cid string) (*campaignAccum, bool) {
	if c, ok := az.campaigns[cid]; ok {
		return c, true
	}
	if len(az.campaigns) >= MaxCampaigns {
		if !az.droppedCampaigns[cid] {
			az.campaignsDropped++
			if len(az.droppedCampaigns) < MaxCampaigns {
				az.droppedCampaigns[cid] = true
			}
		}
		return nil, false
	}
	c := &campaignAccum{
		id:          cid,
		maxSeverity: "none",
		maxTier:     "L1",
		protocols:   make(map[string]bool),
		vhosts:      make(map[string]bool),
		signals:     make(map[string]bool),
		mitre:       make(map[string]bool),
		tokens:      make(map[string]bool),
		tokenOrigin: make(map[string]string),
		hasshs:      make(map[string]bool),
		ja4s:        make(map[string]bool),
		canaries:    make(map[string]bool),
		workers:     make(map[string]*workerAccum),
	}
	az.campaigns[cid] = c
	return c, true
}

func (c *campaignAccum) getOrCreateWorker(wid string) *workerAccum {
	if w, ok := c.workers[wid]; ok {
		return w
	}
	if len(c.workers) >= maxWorkersPerCampaign {
		return nil
	}
	w := &workerAccum{
		id:            wid,
		ips:           make(map[string]bool),
		userAgents:    make(map[string]bool),
		protocols:     make(map[string]bool),
		correlatedVia: make(map[string]bool),
	}
	c.workers[wid] = w
	return w
}

func (c *campaignAccum) promoteSeverity(sev string) {
	if severityRank(sev) > severityRank(c.maxSeverity) {
		c.maxSeverity = sev
	}
}

func (c *campaignAccum) promoteTier(tier string) {
	if tierRank(tier) > tierRank(c.maxTier) {
		c.maxTier = tier
	}
}

func (c *campaignAccum) recordCompoundTokens(outboundBytes int) uint64 {
	if outboundBytes < 0 {
		outboundBytes = 0
	}
	stepToks := uint32(max(16, (outboundBytes+3)/4))
	c.meterRing[c.meterRingPos] = stepToks
	c.meterRingPos = (c.meterRingPos + 1) % meterTokenRingCap
	if c.meterRingLen < meterTokenRingCap {
		c.meterRingLen++
	}
	var ctxToks uint64
	for i := uint8(0); i < c.meterRingLen; i++ {
		ctxToks += uint64(c.meterRing[i])
	}
	return ctxToks + 128
}

func (az *analyzer) recordMITRE(techID, cid, indicator string, at time.Time) {
	spec, ok := mitreByID[techID]
	if !ok {
		return
	}
	acc, exists := az.mitre[techID]
	if !exists {
		acc = &mitreAccum{
			spec:       spec,
			campaigns:  make(map[string]bool),
			indicators: make(map[string]bool),
		}
		az.mitre[techID] = acc
	}
	acc.count++
	if cid != "" && len(acc.campaigns) < MaxCampaigns {
		acc.campaigns[cid] = true
	}
	if indicator != "" && len(acc.indicators) < maxMITREIndicators {
		acc.indicators[indicator] = true
	}
	if !at.IsZero() {
		if acc.firstSeen.IsZero() || at.Before(acc.firstSeen) {
			acc.firstSeen = at
		}
		if acc.lastSeen.IsZero() || at.After(acc.lastSeen) {
			acc.lastSeen = at
		}
	}
}

func (az *analyzer) upsertIOC(iocType, val, cid string, at time.Time, proto string, techs []string) {
	if iocType == "" || val == "" {
		return
	}
	key := iocType + "\x00" + val + "\x00" + cid
	acc, exists := az.iocs[key]
	if !exists {
		if len(az.iocs) >= MaxIOCs {
			if !az.droppedIOCs[key] {
				az.iocsDropped++
				if len(az.droppedIOCs) < MaxIOCs {
					az.droppedIOCs[key] = true
				}
			}
			return
		}
		acc = &iocAccum{
			iocType:    iocType,
			value:      val,
			campaignID: cid,
			severity:   "low",
			tier:       "L1",
			protocols:  make(map[string]bool),
			mitre:      make(map[string]bool),
		}
		az.iocs[key] = acc
	}
	acc.count++
	if !at.IsZero() {
		if acc.firstSeen.IsZero() || at.Before(acc.firstSeen) {
			acc.firstSeen = at
		}
		if acc.lastSeen.IsZero() || at.After(acc.lastSeen) {
			acc.lastSeen = at
		}
	}
	if proto != "" {
		acc.protocols[proto] = true
	}
	for _, t := range techs {
		acc.mitre[t] = true
	}
}

func (az *analyzer) buildReport() *Report {
	genAt := epochZeroRFC3339
	if !az.lastSeen.IsZero() {
		genAt = az.lastSeen.UTC().Format(time.RFC3339)
	}

	// Finalize campaigns and collect campaign-level severity/tier/ADCR for IOC enrichment.
	campReports := make([]CampaignReport, 0, len(az.campaigns))
	campSev := make(map[string]string, len(az.campaigns))
	campTier := make(map[string]string, len(az.campaigns))

	var totalWorkers int
	var totalTokensRedeemed int
	var totalCorrelations int
	var maxDepth int
	var totalBytes uint64
	var totalLatencyMS uint64
	var totalEstTokens uint64
	var totalEvents int
	maxTier := "L1"

	for _, c := range az.campaigns {
		// Count inferred cross-worker correlations if signal records were absent.
		inferredCorr := 0
		for _, w := range c.workers {
			inferredCorr += len(w.correlatedVia)
		}
		if inferredCorr > c.correlations {
			c.correlations = inferredCorr
		}

		// Apply canonical floor severity & confidence tier matching Ouroboros verdict rules.
		switch {
		case c.correlations > 0 || c.maxDepth >= 4:
			c.promoteSeverity("critical")
			c.promoteTier("L4")
		case c.maxDepth > 0:
			c.promoteSeverity("high")
			c.promoteTier("L3")
		case c.tokensRedeemed > 0:
			c.promoteSeverity("medium")
			c.promoteTier("L3")
		case c.hasProbe:
			c.promoteSeverity("medium")
			c.promoteTier("L2")
		case c.eventCount > 0 || c.signalCount > 0:
			c.promoteSeverity("low")
			c.promoteTier("L1")
		}

		campSev[c.id] = c.maxSeverity
		campTier[c.id] = c.maxTier
		if tierRank(c.maxTier) > tierRank(maxTier) {
			maxTier = c.maxTier
		}

		// Sort timeline deterministically by timestamp, then ingestion order/seq.
		slices.SortFunc(c.timeline, func(a, b timelineItem) int {
			if cmp := compareTimes(a.at, b.at); cmp != 0 {
				return cmp
			}
			if a.entry.Seq != b.entry.Seq {
				if a.entry.Seq < b.entry.Seq {
					return -1
				}
				return 1
			}
			if a.order < b.order {
				return -1
			}
			if a.order > b.order {
				return 1
			}
			return strings.Compare(a.entry.Kind, b.entry.Kind)
		})
		timeline := make([]TimelineEntry, len(c.timeline))
		for i, item := range c.timeline {
			timeline[i] = item.entry
		}

		// Sort workers deterministically by FirstSeen, then WorkerID.
		workerList := make([]*workerAccum, 0, len(c.workers))
		for _, w := range c.workers {
			workerList = append(workerList, w)
		}
		slices.SortFunc(workerList, func(a, b *workerAccum) int {
			if cmp := compareTimes(a.firstSeen, b.firstSeen); cmp != 0 {
				return cmp
			}
			return strings.Compare(a.id, b.id)
		})
		workers := make([]WorkerProfile, len(workerList))
		for i, w := range workerList {
			workers[i] = WorkerProfile{
				WorkerID:      w.id,
				IPs:           sortedKeys(w.ips),
				UserAgents:    sortedKeys(w.userAgents),
				JA4:           w.ja4,
				Protocols:     sortedKeys(w.protocols),
				EventCount:    w.eventCount,
				SignalCount:   w.signalCount,
				MaxDepth:      w.maxDepth,
				FirstSeen:     formatTimeOrEmpty(w.firstSeen),
				LastSeen:      formatTimeOrEmpty(w.lastSeen),
				CorrelatedVia: sortedKeys(w.correlatedVia),
			}
		}

		var durMS int64
		if !c.firstSeen.IsZero() && !c.lastSeen.IsZero() && c.lastSeen.After(c.firstSeen) {
			durMS = c.lastSeen.Sub(c.firstSeen).Milliseconds()
		}

		estADCR := computeOfflineADCR(c.estClientTokens, uint64(c.eventCount), c.outboundBytes)

		cr := CampaignReport{
			CampaignID:      c.id,
			FirstSeen:       formatTimeOrEmpty(c.firstSeen),
			LastSeen:        formatTimeOrEmpty(c.lastSeen),
			DurationMS:      durMS,
			EventCount:      c.eventCount,
			SignalCount:     c.signalCount,
			MaxDepth:        c.maxDepth,
			MaxSeverity:     c.maxSeverity,
			RecommendedTier: c.maxTier,
			Action:          actionForTier(c.maxTier),
			Correlations:    c.correlations,
			TokensIssued:    c.tokensIssued,
			TokensRedeemed:  c.tokensRedeemed,
			OutboundBytes:   c.outboundBytes,
			TotalLatencyMS:  c.totalLatencyMS,
			EstClientTokens: c.estClientTokens,
			EstADCR:         estADCR,
			Protocols:       nonNilStrings(sortedKeys(c.protocols)),
			ProtocolChain:   nonNilStrings(c.protocolChain),
			VHosts:          sortedKeys(c.vhosts),
			Signals:         nonNilStrings(sortedKeys(c.signals)),
			MITRETechniques: nonNilStrings(sortedKeys(c.mitre)),
			HoneyTokens:     sortedKeys(c.tokens),
			HASSHs:          sortedKeys(c.hasshs),
			JA4s:            sortedKeys(c.ja4s),
			DNSCanaries:     sortedKeys(c.canaries),
			Workers:         workers,
			Timeline:        timeline,
			TimelineDropped: c.timelineDropped,
		}
		campReports = append(campReports, cr)

		totalWorkers += len(workers)
		totalTokensRedeemed += c.tokensRedeemed
		totalCorrelations += c.correlations
		if c.maxDepth > maxDepth {
			maxDepth = c.maxDepth
		}
		totalBytes += c.outboundBytes
		totalLatencyMS += c.totalLatencyMS
		totalEstTokens += c.estClientTokens
		totalEvents += c.eventCount
	}

	// Deterministic campaign ordering: highest risk tier/severity/correlations/depth first, then CampaignID.
	slices.SortFunc(campReports, func(a, b CampaignReport) int {
		if cmp := tierRank(b.RecommendedTier) - tierRank(a.RecommendedTier); cmp != 0 {
			return cmp
		}
		if cmp := severityRank(b.MaxSeverity) - severityRank(a.MaxSeverity); cmp != 0 {
			return cmp
		}
		if a.Correlations != b.Correlations {
			return b.Correlations - a.Correlations
		}
		if a.MaxDepth != b.MaxDepth {
			return b.MaxDepth - a.MaxDepth
		}
		aTotal := a.EventCount + a.SignalCount
		bTotal := b.EventCount + b.SignalCount
		if aTotal != bTotal {
			return bTotal - aTotal
		}
		return strings.Compare(a.CampaignID, b.CampaignID)
	})

	// Build deterministic MITRE matches sorted by Count desc, TechniqueID asc.
	mitreList := make([]MITREMatch, 0, len(az.mitre))
	for _, acc := range az.mitre {
		mitreList = append(mitreList, MITREMatch{
			TechniqueID: acc.spec.id,
			Name:        acc.spec.name,
			Tactic:      acc.spec.tactic,
			Count:       acc.count,
			CampaignIDs: nonNilStrings(sortedKeys(acc.campaigns)),
			Indicators:  nonNilStrings(sortedKeys(acc.indicators)),
			FirstSeen:   formatTimeOrEmpty(acc.firstSeen),
			LastSeen:    formatTimeOrEmpty(acc.lastSeen),
		})
	}
	slices.SortFunc(mitreList, func(a, b MITREMatch) int {
		if a.Count != b.Count {
			return b.Count - a.Count
		}
		return strings.Compare(a.TechniqueID, b.TechniqueID)
	})

	// Build deterministic IOC list enriched with campaign verdict metadata.
	iocList := make([]IOCEntry, 0, len(az.iocs))
	for _, acc := range az.iocs {
		sev := campSev[acc.campaignID]
		if severityRank(sev) < severityRank(acc.severity) {
			sev = acc.severity
		}
		if sev == "" || sev == "none" {
			sev = "low"
		}
		tier := campTier[acc.campaignID]
		if tierRank(tier) < tierRank(acc.tier) {
			tier = acc.tier
		}
		if tier == "" {
			tier = "L1"
		}
		iocList = append(iocList, IOCEntry{
			Type:            acc.iocType,
			Value:           acc.value,
			CampaignID:      acc.campaignID,
			Severity:        sev,
			RecommendedTier: tier,
			Action:          actionForTier(tier),
			FirstSeen:       formatTimeOrEmpty(acc.firstSeen),
			LastSeen:        formatTimeOrEmpty(acc.lastSeen),
			Count:           max(1, acc.count),
			Protocols:       sortedKeys(acc.protocols),
			MITRETechniques: sortedKeys(acc.mitre),
		})
	}
	slices.SortFunc(iocList, func(a, b IOCEntry) int {
		if cmp := strings.Compare(a.Type, b.Type); cmp != 0 {
			return cmp
		}
		if cmp := strings.Compare(a.Value, b.Value); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.CampaignID, b.CampaignID)
	})

	sevCounts := make(map[string]int, len(az.severityCounts))
	for k, v := range az.severityCounts {
		sevCounts[k] = v
	}

	return &Report{
		SchemaVersion: SchemaVersion,
		GeneratedAt:   genAt,
		Summary: Summary{
			TotalLines:         az.totalLines,
			EventsParsed:       az.eventsParsed,
			SignalsParsed:      az.signalsParsed,
			NativeRecords:      az.nativeRecords,
			OCSFRecords:        az.ocsfRecords,
			ParseErrors:        az.parseErrors,
			CampaignsTotal:     len(campReports),
			CampaignsDropped:   az.campaignsDropped,
			WorkersTotal:       totalWorkers,
			UniqueIPs:          len(az.uniqueIPs),
			TokensObserved:     len(az.tokensObserved),
			TokensRedeemed:     totalTokensRedeemed,
			Correlations:       totalCorrelations,
			MaxDepth:           maxDepth,
			TotalBytes:         totalBytes,
			TotalLatencyMS:     totalLatencyMS,
			EstClientTokens:    totalEstTokens,
			EstADCR:            computeOfflineADCR(totalEstTokens, uint64(totalEvents), totalBytes),
			MITRECount:         len(mitreList),
			IOCCount:           len(iocList),
			IOCsDropped:        az.iocsDropped,
			FirstSeen:          formatTimeOrEmpty(az.firstSeen),
			LastSeen:           formatTimeOrEmpty(az.lastSeen),
			Protocols:          nonNilStrings(sortedKeys(az.protocols)),
			SeverityCounts:     sevCounts,
			RecommendedMaxTier: maxTier,
			RecommendedAction:  actionForTier(maxTier),
		},
		MITRE:           mitreList,
		Campaigns:       campReports,
		IOCs:            iocList,
		timelineRecords: az.timelineRecords,
		timelineTotal:   az.timelineTotal,
	}
}

type mitreHit struct {
	id        string
	indicator string
}

// matchMITRE evaluates all 14 deterministic MITRE ATT&CK rules against a single
// normalized telemetry record and returns hits in canonical catalog order.
func matchMITRE(rec normalizedRecord) []mitreHit {
	rk := strings.ToLower(rec.routeKind)
	method := strings.ToUpper(rec.method)
	ua := strings.ToLower(rec.userAgent)
	tokAction := strings.ToLower(rec.tokenAction)
	proto := inferProtocol(rec)

	// Gather normalized lowercase paths (primary path + any signal evidence objects).
	paths := make([]string, 0, 1+len(rec.extraPaths))
	if rec.path != "" {
		paths = append(paths, stripQueryLower(rec.path))
	}
	for _, ep := range rec.extraPaths {
		if ep != "" {
			paths = append(paths, stripQueryLower(ep))
		}
	}

	// Gather signal rules associated with this record.
	rules := make([]string, 0, 1+len(rec.extraSignals))
	if rec.rule != "" {
		rules = append(rules, strings.ToLower(rec.rule))
	}
	for _, s := range rec.extraSignals {
		rules = append(rules, strings.ToLower(s))
	}

	hasRule := func(targets ...string) (string, bool) {
		for _, r := range rules {
			for _, t := range targets {
				if r == t {
					return r, true
				}
			}
		}
		return "", false
	}

	var hits []mitreHit

	// 1. T1595: Active Scanning
	if ind, ok := matchT1595(rk, paths, hasRule); ok {
		hits = append(hits, mitreHit{id: "T1595", indicator: ind})
	}
	// 2. T1552.001: Credentials in Files
	if ind, ok := matchT1552001(rk, paths); ok {
		hits = append(hits, mitreHit{id: "T1552.001", indicator: ind})
	}
	// 3. T1552.005: Cloud Instance Metadata API
	if ind, ok := matchT1552005(rk, paths); ok {
		hits = append(hits, mitreHit{id: "T1552.005", indicator: ind})
	}
	// 4. T1078: Valid Accounts
	if ind, ok := matchT1078(rk, tokAction, hasRule); ok {
		hits = append(hits, mitreHit{id: "T1078", indicator: ind})
	}
	// 5. T1021.004: Remote Services: SSH
	if ind, ok := matchT1021004(rk, method, paths); ok {
		hits = append(hits, mitreHit{id: "T1021.004", indicator: ind})
	}
	// 6. T1048.003: Exfiltration Over Unencrypted Non-C2 Protocol (DNS)
	if ind, ok := matchT1048003(rk, method, paths); ok {
		hits = append(hits, mitreHit{id: "T1048.003", indicator: ind})
	}
	// 7. T1213: Data from Information Repositories
	if ind, ok := matchT1213(rk, method, ua, proto, paths); ok {
		hits = append(hits, mitreHit{id: "T1213", indicator: ind})
	}
	// 8. T1190: Exploit Public-Facing Application
	if ind, ok := matchT1190(rk, tokAction, paths, hasRule); ok {
		hits = append(hits, mitreHit{id: "T1190", indicator: ind})
	}
	// 9. T1592: Gather Victim Host Information
	if ind, ok := matchT1592(rk, paths); ok {
		hits = append(hits, mitreHit{id: "T1592", indicator: ind})
	}
	// 10. T1071.003: Application Layer Protocol: Mail Protocols (SMTP)
	if ind, ok := matchT1071003(rk, method, paths); ok {
		hits = append(hits, mitreHit{id: "T1071.003", indicator: ind})
	}
	// 11. T1610: Deploy Container (Docker Engine / OCI Registry)
	if ind, ok := matchT1610(rk, paths, rec.summary); ok {
		hits = append(hits, mitreHit{id: "T1610", indicator: ind})
	}
	// 12. T1087.002: Account Discovery: Domain Account (LDAPv3 Directory)
	if ind, ok := matchT1087002(rk, method, paths); ok {
		hits = append(hits, mitreHit{id: "T1087.002", indicator: ind})
	}
	// 13. T1555.006: Credentials from Password Stores: Cloud Secrets Management Stores (Vault / Consul / etcd)
	if ind, ok := matchT1555006(rk, paths); ok {
		hits = append(hits, mitreHit{id: "T1555.006", indicator: ind})
	}
	// 14. T1530: Data from Cloud Storage (Elasticsearch / OpenSearch Cluster Decoy)
	if ind, ok := matchT1530(rk, paths); ok {
		hits = append(hits, mitreHit{id: "T1530", indicator: ind})
	}

	return hits
}

func matchT1595(rk string, paths []string, hasRule func(...string) (string, bool)) (string, bool) {
	if r, ok := hasRule("recon_lure_hit"); ok {
		return "rule:" + r, true
	}
	if strings.HasPrefix(rk, "recon_") ||
		strings.HasPrefix(rk, "labyrinth_") ||
		strings.HasPrefix(rk, "catch_all") ||
		strings.HasPrefix(rk, "decoy_") ||
		strings.HasPrefix(rk, "agent_trap_") {
		return "route:" + rk, true
	}
	for _, p := range paths {
		switch p {
		case "/.env", "/robots.txt", "/sitemap.xml", "/openapi.json", "/swagger.json", "/actuator":
			return "path:" + p, true
		}
		if strings.HasPrefix(p, "/actuator/") || isAgentTrapPath(p) {
			return "path:" + p, true
		}
	}
	return "", false
}

func matchT1552001(rk string, paths []string) (string, bool) {
	switch rk {
	case "recon_env", "recon_git", "labyrinth_git", "labyrinth_s3_object", "k8s_secrets":
		return "route:" + rk, true
	}
	if strings.HasPrefix(rk, "secret_") {
		return "route:" + rk, true
	}
	for _, p := range paths {
		if p == "/.env" ||
			p == "/.git" ||
			strings.HasPrefix(p, "/.git/") ||
			p == "/api/v1/secrets" ||
			strings.HasPrefix(p, "/api/v1/secrets/") ||
			strings.Contains(p, "kubeconfig") ||
			strings.Contains(p, "iam-keys") ||
			strings.Contains(p, "terraform.tfstate") {
			return "path:" + p, true
		}
	}
	return "", false
}

func matchT1552005(rk string, paths []string) (string, bool) {
	if strings.HasPrefix(rk, "cloud_meta_") {
		return "route:" + rk, true
	}
	for _, p := range paths {
		if strings.HasPrefix(p, "/latest/meta-data") || p == "/socks5/imds" || strings.HasPrefix(p, "/socks5/imds/") {
			return "path:" + p, true
		}
	}
	return "", false
}

func matchT1078(rk, tokAction string, hasRule func(...string) (string, bool)) (string, bool) {
	if r, ok := hasRule("honeytoken_redeemed", "multi_worker_correlation", "stateful_chain_pivot"); ok {
		return "rule:" + r, true
	}
	if tokAction == "redeemed" {
		return "token_action:redeemed", true
	}
	if rk == "auth_login" || rk == "auth_exchange" {
		return "route:" + rk, true
	}
	return "", false
}

func matchT1021004(rk, method string, paths []string) (string, bool) {
	if rk == "ssh_decoy" {
		return "route:ssh_decoy", true
	}
	if method == "SSH" {
		return "method:SSH", true
	}
	for _, p := range paths {
		if p == "/ssh" || strings.HasPrefix(p, "/ssh/") {
			return "path:" + p, true
		}
	}
	return "", false
}

func matchT1048003(rk, method string, paths []string) (string, bool) {
	if rk == "dns_decoy" {
		return "route:dns_decoy", true
	}
	if method == "DNS" {
		return "method:DNS", true
	}
	for _, p := range paths {
		if p == "/dns" || strings.HasPrefix(p, "/dns/") {
			return "path:" + p, true
		}
	}
	return "", false
}

func matchT1213(rk, method, ua, proto string, paths []string) (string, bool) {
	if rk == "labyrinth_git" ||
		strings.HasPrefix(rk, "labyrinth_s3_") ||
		rk == "redis_decoy" ||
		rk == "pg_decoy" ||
		rk == "mysql_decoy" ||
		rk == "memcached_decoy" ||
		rk == "amqp_decoy" ||
		rk == "grpc_decoy" ||
		rk == "mqtt_decoy" ||
		rk == "mongo_decoy" ||
		rk == "kafka_decoy" ||
		rk == "nats_decoy" ||
		rk == "modbus_decoy" ||
		strings.HasPrefix(rk, "registry_") ||
		strings.HasPrefix(rk, "ai_gateway_") {
		return "route:" + rk, true
	}
	if method == "REDIS" || method == "POSTGRES" || method == "MYSQL" || method == "MEMCACHED" || method == "AMQP" || method == "GRPC" || method == "MQTT" || method == "MONGODB" || method == "KAFKA" || method == "NATS" || method == "MODBUS" {
		return "method:" + method, true
	}
	isLegacyContainerAPI := strings.HasPrefix(rk, "container_api_")
	for _, p := range paths {
		if p == "/s3" || strings.HasPrefix(p, "/s3/") ||
			p == "/mysql" || strings.HasPrefix(p, "/mysql/") ||
			p == "/memcached" || strings.HasPrefix(p, "/memcached/") ||
			p == "/amqp" || strings.HasPrefix(p, "/amqp/") ||
			p == "/grpc" || strings.HasPrefix(p, "/grpc/") ||
			p == "/mqtt" || strings.HasPrefix(p, "/mqtt/") ||
			p == "/mongo" || strings.HasPrefix(p, "/mongo/") ||
			p == "/mongodb" || strings.HasPrefix(p, "/mongodb/") ||
			p == "/kafka" || strings.HasPrefix(p, "/kafka/") ||
			p == "/nats" || strings.HasPrefix(p, "/nats/") ||
			p == "/modbus" || strings.HasPrefix(p, "/modbus/") ||
			(!isLegacyContainerAPI && isRegistryPath(p)) ||
			p == "/v1/models" || p == "/v1/chat/completions" || p == "/v1/files" ||
			p == "/api/v1/rag" || strings.HasPrefix(p, "/api/v1/rag/") {
			return "path:" + p, true
		}
	}
	if proto == "amqp" && strings.HasPrefix(ua, "amqp-client/") {
		return "ua:" + ua, true
	}
	if proto == "grpc" && strings.HasPrefix(ua, "grpc-client/") {
		return "ua:" + ua, true
	}
	if proto == "mqtt" && strings.HasPrefix(ua, "mqtt-client/") {
		return "ua:" + ua, true
	}
	if proto == "mongodb" && strings.HasPrefix(ua, "mongo-client/") {
		return "ua:" + ua, true
	}
	if proto == "kafka" && strings.HasPrefix(ua, "kafka-client/") {
		return "ua:" + ua, true
	}
	if proto == "nats" && strings.HasPrefix(ua, "nats-client/") {
		return "ua:" + ua, true
	}
	if proto == "modbus" && strings.HasPrefix(ua, "modbus-client/") {
		return "ua:" + ua, true
	}
	return "", false
}

func matchT1190(rk, tokAction string, paths []string, hasRule func(...string) (string, bool)) (string, bool) {
	if r, ok := hasRule("exploit_probe_captured"); ok {
		return "rule:" + r, true
	}
	if rk == "mcp_probe" || rk == "graphql_probe" || strings.HasPrefix(rk, "catch_all") || rk == "decoy_actuator" {
		return "route:" + rk, true
	}
	if tokAction == "invalid" {
		return "token_action:invalid", true
	}
	for _, p := range paths {
		if p == "/modbus/write" || strings.HasPrefix(p, "/modbus/write/") {
			return "path:" + p, true
		}
	}
	return "", false
}

func matchT1592(rk string, paths []string) (string, bool) {
	switch rk {
	case "recon_openapi", "mcp_initialize", "mcp_tools_list", "graphql_introspection", "ai_gateway_models":
		return "route:" + rk, true
	}
	if strings.HasPrefix(rk, "service_") || strings.HasPrefix(rk, "node_") || strings.HasPrefix(rk, "agent_trap_") {
		return "route:" + rk, true
	}
	for _, p := range paths {
		switch p {
		case "/openapi.json", "/swagger.json", "/mcp", "/graphql", "/v1/models", "/modbus/device-id":
			return "path:" + p, true
		}
		if strings.HasPrefix(p, "/mcp/") ||
			strings.HasPrefix(p, "/api/v1/services") ||
			strings.HasPrefix(p, "/api/v1/nodes/") ||
			strings.HasPrefix(p, "/modbus/device-id/") ||
			isAgentTrapPath(p) {
			return "path:" + p, true
		}
	}
	return "", false
}

func matchT1071003(rk, method string, paths []string) (string, bool) {
	if rk == "smtp_decoy" {
		return "route:smtp_decoy", true
	}
	if method == "SMTP" {
		return "method:SMTP", true
	}
	for _, p := range paths {
		if p == "/smtp" || strings.HasPrefix(p, "/smtp/") {
			return "path:" + p, true
		}
	}
	return "", false
}

func matchT1610(rk string, paths []string, summary string) (string, bool) {
	if strings.HasPrefix(rk, "registry_") {
		return "", false
	}
	if strings.HasPrefix(rk, "container_api_") {
		return "route:" + rk, true
	}
	if strings.Contains(strings.ToLower(summary), "container_escape_attempt") {
		return "action:container_escape_attempt", true
	}
	for _, p := range paths {
		if p == "container_escape_attempt" ||
			p == "/containers/create" ||
			p == "/containers/json" ||
			p == "/images/json" ||
			((p == "/v2" || strings.HasPrefix(p, "/v2/")) && !isRegistryPath(p)) {
			return "path:" + p, true
		}
	}
	return "", false
}

func matchT1087002(rk, method string, paths []string) (string, bool) {
	if rk == "ldap_decoy" {
		return "route:ldap_decoy", true
	}
	if method == "LDAP" {
		return "method:LDAP", true
	}
	for _, p := range paths {
		if p == "/ldap" || strings.HasPrefix(p, "/ldap/") {
			return "path:" + p, true
		}
	}
	return "", false
}

func matchT1555006(rk string, paths []string) (string, bool) {
	if strings.HasPrefix(rk, "vault_") ||
		strings.HasPrefix(rk, "consul_") ||
		strings.HasPrefix(rk, "etcd_") {
		return "route:" + rk, true
	}
	for _, p := range paths {
		if isVaultPath(p) || isConsulPath(p) || isEtcdPath(p) {
			return "path:" + p, true
		}
	}
	return "", false
}

func matchT1530(rk string, paths []string) (string, bool) {
	if strings.HasPrefix(rk, "search_") || strings.HasPrefix(rk, "registry_") {
		return "route:" + rk, true
	}
	isLegacyContainerAPI := strings.HasPrefix(rk, "container_api_")
	for _, p := range paths {
		if isSearchPath(p) {
			return "path:" + p, true
		}
		if !isLegacyContainerAPI && isRegistryPath(p) {
			return "path:" + p, true
		}
	}
	return "", false
}

func isRegistryPath(p string) bool {
	if len(p) > 1 && strings.HasSuffix(p, "/") {
		p = strings.TrimSuffix(p, "/")
	}
	if p == "/v2" || p == "/v2/_catalog" {
		return true
	}
	if !strings.HasPrefix(p, "/v2/") {
		return false
	}
	rest := p[len("/v2/"):]
	if strings.HasSuffix(rest, "/tags/list") {
		repo := strings.TrimSuffix(rest, "/tags/list")
		return isValidRegistryRepoName(repo)
	}
	if idx := strings.LastIndex(rest, "/manifests/"); idx > 0 {
		repo := rest[:idx]
		ref := rest[idx+len("/manifests/"):]
		return isValidRegistryRepoName(repo) && isValidRegistryRef(ref)
	}
	if idx := strings.LastIndex(rest, "/blobs/"); idx > 0 {
		repo := rest[:idx]
		digest := rest[idx+len("/blobs/"):]
		return isValidRegistryRepoName(repo) && isValidRegistryDigest(digest)
	}
	return false
}

func isValidRegistryRepoName(repo string) bool {
	if len(repo) < 1 || len(repo) > 128 || strings.Contains(repo, "..") {
		return false
	}
	segs := strings.Split(repo, "/")
	if len(segs) < 1 || len(segs) > 4 {
		return false
	}
	for _, seg := range segs {
		if len(seg) == 0 {
			return false
		}
		c0 := seg[0]
		if !((c0 >= 'a' && c0 <= 'z') || (c0 >= '0' && c0 <= '9')) {
			return false
		}
		for i := 1; i < len(seg); i++ {
			c := seg[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
				return false
			}
		}
	}
	return true
}

func isValidRegistryRef(ref string) bool {
	if isValidRegistryDigest(ref) {
		return true
	}
	if len(ref) < 1 || len(ref) > 128 || ref == "." || strings.Contains(ref, "..") {
		return false
	}
	for i := 0; i < len(ref); i++ {
		c := ref[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func isValidRegistryDigest(d string) bool {
	const prefix = "sha256:"
	return strings.HasPrefix(d, prefix) && len(d) == len(prefix)+64 && isHexLower(d[len(prefix):])
}

func isAgentTrapPath(p string) bool {
	if len(p) > 1 && strings.HasSuffix(p, "/") {
		p = strings.TrimSuffix(p, "/")
	}
	switch p {
	case "/.well-known/agent.json",
		"/.well-known/agent-card.json",
		"/llms.txt",
		"/llms-full.txt",
		"/.well-known/ai-plugin.json",
		"/ai-plugin.json",
		"/openapi-internal.json":
		return true
	}
	return false
}

func isSearchPath(p string) bool {
	if len(p) > 1 && strings.HasSuffix(p, "/") {
		p = strings.TrimSuffix(p, "/")
	}
	switch p {
	case "/_cluster/health", "/_cat/indices", "/_cat/nodes", "/_mapping", "/_search":
		return true
	}
	const searchSuffix = "/_search"
	if len(p) <= len(searchSuffix)+1 || !strings.HasPrefix(p, "/") || !strings.HasSuffix(p, searchSuffix) {
		return false
	}
	idx := p[1 : len(p)-len(searchSuffix)]
	return isValidSearchIndex(idx)
}

func isValidSearchIndex(idx string) bool {
	if len(idx) < 1 || len(idx) > 64 {
		return false
	}
	if strings.Contains(idx, "..") {
		return false
	}
	switch idx {
	case "s3", "v1", "v2", "v3", "api", "apis", "latest", "containers", "images", "mcp", "graphql", "ws":
		return false
	}
	c0 := idx[0]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= '0' && c0 <= '9')) {
		return false
	}
	for i := 1; i < len(idx); i++ {
		c := idx[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func isVaultPath(p string) bool {
	switch p {
	case "/v1/sys/health", "/v1/sys/seal-status", "/v1/sys/mounts", "/v1/auth/token/lookup-self", "/v1/secret/data", "/v1/secret/metadata":
		return true
	}
	return strings.HasPrefix(p, "/v1/secret/data/") || strings.HasPrefix(p, "/v1/secret/metadata/")
}

func isConsulPath(p string) bool {
	switch p {
	case "/v1/agent/self", "/v1/catalog/services", "/v1/kv":
		return true
	}
	return strings.HasPrefix(p, "/v1/kv/")
}

func isEtcdPath(p string) bool {
	switch p {
	case "/v3/kv/range", "/v3/maintenance/status", "/v3/cluster/member/list":
		return true
	}
	return false
}

func computeOfflineADCR(estClientTokens, eventCount, outboundBytes uint64) float64 {
	if estClientTokens == 0 {
		return 0
	}
	attackerUSD := float64(estClientTokens) * 0.25 * (0.30 / 1e6)
	// Baseline synthetic defender CPU estimate (~50us per handled event, min 1us)
	// paired with outbound bandwidth cost matching Ouroboros meter.go.
	execUS := eventCount * 50
	if execUS < 1 {
		execUS = 1
	}
	defenderUSD := float64(execUS)*1.2e-11 + float64(outboundBytes)*9.0e-11
	if defenderUSD <= 0 {
		return 0
	}
	ratio := attackerUSD / defenderUSD
	if math.IsNaN(ratio) || math.IsInf(ratio, 0) || ratio < 0 {
		return 0
	}
	return math.Round(ratio*100) / 100
}

func inferProtocol(rec normalizedRecord) string {
	rk := strings.ToLower(rec.routeKind)
	lp := stripQueryLower(rec.path)
	ua := strings.ToLower(rec.userAgent)
	switch {
	case rk == "ssh_decoy" || rec.method == "SSH" || lp == "/ssh" || strings.HasPrefix(lp, "/ssh/"):
		return "ssh"
	case rk == "redis_decoy" || rec.method == "REDIS":
		return "redis"
	case rk == "pg_decoy" || rec.method == "POSTGRES":
		return "postgres"
	case rk == "mysql_decoy" || rec.method == "MYSQL" || lp == "/mysql" || strings.HasPrefix(lp, "/mysql/"):
		return "mysql"
	case rk == "ldap_decoy" || rec.method == "LDAP" || lp == "/ldap" || strings.HasPrefix(lp, "/ldap/"):
		return "ldap"
	case rk == "memcached_decoy" || rec.method == "MEMCACHED" || lp == "/memcached" || strings.HasPrefix(lp, "/memcached/"):
		return "memcached"
	case rk == "amqp_decoy" || rec.method == "AMQP" || lp == "/amqp" || strings.HasPrefix(lp, "/amqp/"):
		return "amqp"
	case rk == "grpc_decoy" || rec.method == "GRPC" || lp == "/grpc" || strings.HasPrefix(lp, "/grpc/"):
		return "grpc"
	case rk == "mqtt_decoy" || rec.method == "MQTT" || lp == "/mqtt" || strings.HasPrefix(lp, "/mqtt/"):
		return "mqtt"
	case rk == "socks_decoy" || rec.method == "SOCKS5" || lp == "/socks5" || strings.HasPrefix(lp, "/socks5/"):
		return "socks5"
	case rk == "mongo_decoy" || rec.method == "MONGODB" || lp == "/mongo" || strings.HasPrefix(lp, "/mongo/") || lp == "/mongodb" || strings.HasPrefix(lp, "/mongodb/"):
		return "mongodb"
	case rk == "kafka_decoy" || rec.method == "KAFKA" || lp == "/kafka" || strings.HasPrefix(lp, "/kafka/"):
		return "kafka"
	case rk == "nats_decoy" || rec.method == "NATS" || lp == "/nats" || strings.HasPrefix(lp, "/nats/"):
		return "nats"
	case rk == "modbus_decoy" || rec.method == "MODBUS" || lp == "/modbus" || strings.HasPrefix(lp, "/modbus/"):
		return "modbus"
	case rk == "dns_decoy" || rec.method == "DNS" || lp == "/dns" || strings.HasPrefix(lp, "/dns/"):
		return "dns"
	case rk == "smtp_decoy" || rec.method == "SMTP" || lp == "/smtp" || strings.HasPrefix(lp, "/smtp/"):
		return "smtp"
	case rk == "ws_decoy" || rk == "ws_upgrade_required" || rec.method == "WEBSOCKET" || lp == "/ws" || strings.HasSuffix(lp, "/ws"):
		return "websocket"
	case strings.HasPrefix(rk, "vault_") || isVaultPath(lp):
		return "vault"
	case strings.HasPrefix(rk, "consul_") || isConsulPath(lp):
		return "consul"
	case strings.HasPrefix(rk, "etcd_") || isEtcdPath(lp):
		return "etcd"
	case strings.HasPrefix(rk, "search_") || isSearchPath(lp):
		return "search"
	case strings.HasPrefix(rk, "agent_trap_") || isAgentTrapPath(lp):
		return "agent_trap"
	case strings.HasPrefix(rk, "registry_"):
		return "registry"
	case strings.HasPrefix(rk, "container_api_"):
		return "container_api"
	case isRegistryPath(lp):
		return "registry"
	case lp == "/_ping" ||
		lp == "/version" ||
		lp == "/containers/json" ||
		lp == "/containers/create" ||
		strings.HasPrefix(lp, "/containers/") ||
		lp == "/images/json" ||
		strings.HasPrefix(lp, "/images/") ||
		lp == "/v2" ||
		strings.HasPrefix(lp, "/v2/"):
		return "container_api"
	case strings.HasPrefix(rk, "ai_gateway_") ||
		lp == "/v1/models" ||
		lp == "/v1/chat/completions" ||
		lp == "/v1/files" ||
		lp == "/api/v1/rag" ||
		strings.HasPrefix(lp, "/api/v1/rag/"):
		return "ai_gateway"
	case rk == "labyrinth_git" || rk == "recon_git" || lp == "/.git" || strings.HasPrefix(lp, "/.git/"):
		return "git"
	case strings.HasPrefix(rk, "labyrinth_s3_") || lp == "/s3" || strings.HasPrefix(lp, "/s3/"):
		return "s3"
	case strings.HasPrefix(rk, "mcp_") || lp == "/mcp" || strings.HasPrefix(lp, "/mcp/"):
		return "mcp"
	case strings.HasPrefix(rk, "graphql_") || lp == "/graphql":
		return "graphql"
	case rk == "" && strings.HasPrefix(ua, "amqp-client/"):
		return "amqp"
	case rk == "" && (rec.method == "" || rec.method == "POST") && strings.HasPrefix(ua, "grpc-client/"):
		return "grpc"
	case rk == "" && rec.method == "" && strings.HasPrefix(ua, "mqtt-client/"):
		return "mqtt"
	case rk == "" && rec.method == "" && strings.HasPrefix(ua, "socks5-client/"):
		return "socks5"
	case rk == "" && rec.method == "" && strings.HasPrefix(ua, "mongo-client/"):
		return "mongodb"
	case rk == "" && rec.method == "" && strings.HasPrefix(ua, "kafka-client/"):
		return "kafka"
	case rk == "" && rec.method == "" && strings.HasPrefix(ua, "nats-client/"):
		return "nats"
	case rk == "" && rec.method == "" && strings.HasPrefix(ua, "modbus-client/"):
		return "modbus"
	case rec.method != "" || lp != "" || rk != "" || rec.rule != "":
		return "http"
	default:
		return ""
	}
}

func isProbeEvent(rec normalizedRecord) bool {
	rk := strings.ToLower(rec.routeKind)
	return rk == "ssh_decoy" ||
		rk == "redis_decoy" ||
		rk == "pg_decoy" ||
		rk == "mysql_decoy" ||
		rk == "ldap_decoy" ||
		rk == "memcached_decoy" ||
		rk == "amqp_decoy" ||
		rk == "grpc_decoy" ||
		rk == "mqtt_decoy" ||
		rk == "socks_decoy" ||
		rk == "mongo_decoy" ||
		rk == "kafka_decoy" ||
		rk == "nats_decoy" ||
		rk == "modbus_decoy" ||
		rk == "dns_decoy" ||
		rk == "smtp_decoy" ||
		rk == "mcp_probe" ||
		rk == "graphql_probe" ||
		rk == "decoy_actuator" ||
		strings.HasPrefix(rk, "catch_all") ||
		strings.HasPrefix(rk, "ai_gateway_") ||
		strings.HasPrefix(rk, "container_api_") ||
		strings.HasPrefix(rk, "registry_") ||
		strings.HasPrefix(rk, "vault_") ||
		strings.HasPrefix(rk, "consul_") ||
		strings.HasPrefix(rk, "etcd_") ||
		strings.HasPrefix(rk, "search_") ||
		strings.HasPrefix(rk, "agent_trap_") ||
		rec.tokenAction == "invalid"
}

func extractHASSH(rec normalizedRecord) string {
	if cand := strings.ToLower(strings.TrimSpace(rec.resourceID)); len(cand) == 32 && isHexLower(cand) {
		return cand
	}
	for _, field := range strings.Fields(rec.payloadSample) {
		if strings.HasPrefix(field, "hassh=") {
			cand := strings.ToLower(strings.TrimPrefix(field, "hassh="))
			if len(cand) == 32 && isHexLower(cand) {
				return cand
			}
		}
	}
	return ""
}

func extractDNSCanary(rec normalizedRecord) string {
	isCanary := strings.EqualFold(rec.path, "/dns/canary") ||
		strings.Contains(strings.ToLower(rec.payloadSample), "canary=true")

	qname := ""
	for _, field := range strings.Fields(rec.payloadSample) {
		if strings.HasPrefix(field, "qname=") {
			qname = strings.TrimSpace(strings.TrimPrefix(field, "qname="))
			break
		}
	}
	if qname == "" && strings.Contains(rec.resourceID, ".") {
		qname = strings.TrimSpace(rec.resourceID)
	}
	qname = strings.TrimSuffix(strings.ToLower(qname), ".")
	if qname == "" {
		return ""
	}
	if isCanary || strings.Contains(qname, ".oast.") {
		return qname
	}
	return ""
}

func isHexLower(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func classifyIP(raw string) (iocType, canonical string, ok bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", false
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return "", "", false
	}
	addr = addr.WithZone("").Unmap()
	if addr.Is4() {
		return "ipv4", addr.String(), true
	}
	if addr.Is6() {
		return "ipv6", addr.String(), true
	}
	return "", "", false
}

func stripQueryLower(p string) string {
	if idx := strings.IndexByte(p, '?'); idx >= 0 {
		p = p[:idx]
	}
	return strings.ToLower(strings.TrimSpace(p))
}

func isSignalRule(rule string) bool {
	switch strings.ToLower(strings.TrimSpace(rule)) {
	case "recon_lure_hit",
		"honeytoken_issued",
		"honeytoken_redeemed",
		"multi_worker_correlation",
		"stateful_chain_pivot",
		"deep_loop_engaged",
		"exploit_probe_captured":
		return true
	default:
		return false
	}
}

func ruleSeverity(rule string) string {
	switch strings.ToLower(strings.TrimSpace(rule)) {
	case "recon_lure_hit", "honeytoken_issued":
		return "low"
	case "honeytoken_redeemed", "exploit_probe_captured":
		return "medium"
	case "stateful_chain_pivot":
		return "high"
	case "multi_worker_correlation", "deep_loop_engaged":
		return "critical"
	default:
		return "low"
	}
}

func ruleConfidenceTier(rule string) string {
	switch strings.ToLower(strings.TrimSpace(rule)) {
	case "recon_lure_hit", "honeytoken_issued":
		return "L1"
	case "exploit_probe_captured":
		return "L2"
	case "honeytoken_redeemed", "stateful_chain_pivot":
		return "L3"
	case "multi_worker_correlation", "deep_loop_engaged":
		return "L4"
	default:
		return "L1"
	}
}

func normalizeSeverity(sev, rule string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical", "high", "medium", "low", "info":
		return strings.ToLower(strings.TrimSpace(sev))
	default:
		if rule != "" {
			return ruleSeverity(rule)
		}
		return "low"
	}
}

func ocsfSeverityName(id int) string {
	switch id {
	case 5:
		return "critical"
	case 4:
		return "high"
	case 3:
		return "medium"
	case 2:
		return "low"
	default:
		return "info"
	}
}

func severityRank(sev string) int {
	switch strings.ToLower(sev) {
	case "info":
		return 1
	case "low":
		return 2
	case "medium":
		return 3
	case "high":
		return 4
	case "critical":
		return 5
	default:
		return 0
	}
}

func tierRank(tier string) int {
	switch strings.ToUpper(tier) {
	case "L1":
		return 1
	case "L2":
		return 2
	case "L3":
		return 3
	case "L4":
		return 4
	default:
		return 0
	}
}

func actionForTier(tier string) string {
	switch strings.ToUpper(tier) {
	case "L4":
		return "contain"
	case "L3":
		return "shadow_divert"
	case "L2":
		return "tarpit"
	default:
		return "observe"
	}
}

func parseOCSFUID(uid string) (campaignID string, seq uint64) {
	rest := ""
	switch {
	case strings.HasPrefix(uid, "evt-"):
		rest = strings.TrimPrefix(uid, "evt-")
	case strings.HasPrefix(uid, "sig-"):
		rest = strings.TrimPrefix(uid, "sig-")
	default:
		return "", 0
	}
	idx := strings.LastIndexByte(rest, '-')
	if idx <= 0 || idx >= len(rest)-1 {
		return "", 0
	}
	n, err := strconv.ParseUint(rest[idx+1:], 10, 64)
	if err != nil {
		return "", 0
	}
	return rest[:idx], n
}

func unmappedString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	default:
		return ""
	}
}

func unmappedInt(m map[string]any, key string) int {
	if m == nil {
		return 0
	}
	v, ok := m[key]
	if !ok || v == nil {
		return 0
	}
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || x < -1e15 || x > 1e15 {
			return 0
		}
		return int(x)
	case int:
		return x
	case int64:
		if x < -1e15 || x > 1e15 {
			return 0
		}
		return int(x)
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(x))
		if err == nil {
			return n
		}
		return 0
	default:
		return 0
	}
}

func clampTime(t time.Time) time.Time {
	if t.IsZero() {
		return time.Time{}
	}
	u := t.UTC()
	if y := u.Year(); y < 1970 || y > 9999 {
		return time.Time{}
	}
	return u
}

func ocsfTime(ms int64) time.Time {
	// Valid UTC range: 1970-01-01T00:00:00.001Z .. 9999-12-31T23:59:59.999Z
	const maxOCSFMillis = 253402300799999
	if ms <= 0 || ms > maxOCSFMillis {
		return time.Time{}
	}
	return time.UnixMilli(ms).UTC()
}

func clampInt(v, hi int) int {
	if v < 0 {
		return 0
	}
	if v > hi {
		return hi
	}
	return v
}

func clampInt64(v, hi int64) int64 {
	if v < 0 {
		return 0
	}
	if v > hi {
		return hi
	}
	return v
}

// cleanField truncates s to at most maxBytes on valid UTF-8 boundaries and trims
// surrounding spaces while preserving printable characters.
func cleanField(s string, maxBytes int) string {
	s = strings.TrimSpace(s)
	if s == "" || maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	// Truncate cleanly without splitting a UTF-8 rune.
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func formatTimeOrEmpty(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func compareTimes(a, b time.Time) int {
	switch {
	case a.IsZero() && b.IsZero():
		return 0
	case a.IsZero():
		return 1
	case b.IsZero():
		return -1
	case a.Before(b):
		return -1
	case a.After(b):
		return 1
	default:
		return 0
	}
}

func sortedKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
