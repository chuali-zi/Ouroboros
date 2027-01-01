package console

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/chuali-zi/Ouroboros/internal/engine"
)

const (
	// SARIFVersion identifies the OASIS SARIF specification version emitted by Ouroboros.
	SARIFVersion = "2.1.0"
	// SARIFSchemaURI is the canonical OASIS SARIF 2.1.0 JSON Schema URI.
	SARIFSchemaURI = "https://json.schemastore.org/sarif-2.1.0.json"
	// SARIFMediaType is the HTTP media type for OASIS SARIF 2.1.0 JSON documents.
	SARIFMediaType = "application/sarif+json; charset=utf-8"
	// SARIFProductVersion identifies the Ouroboros release version recorded in SARIF tool.driver.
	SARIFProductVersion = "v7.3.0"
	// SARIFSemanticVersion is the SemVer 2.0.0 tool version recorded in SARIF tool.driver.
	SARIFSemanticVersion = "7.3.0"
	// SARIFSchemaVersion identifies the Ouroboros SARIF run property bag schema.
	SARIFSchemaVersion = "ouroboros-sarif-v1"
	// MaxSARIFResults caps the maximum number of SARIF results emitted per run.
	MaxSARIFResults = 1024

	defaultSARIFRateLimit  = 60
	defaultSARIFRateWindow = 10 * time.Second
	maxSARIFQueryBytes     = 160

	sarifToolName        = "Ouroboros"
	sarifToolFullName    = "Ouroboros Active-Defense Honeypot & Autonomous AI Threat Observatory"
	sarifInformationURI  = "https://github.com/chuali-zi/Ouroboros"
	sarifTaxonomyName    = "MITRE ATT&CK"
	sarifTaxonomyVersion = "15.1"
	sarifTaxonomyOrg     = "MITRE"
	sarifTaxonomyInfoURI = "https://attack.mitre.org/"
	sarifSourceLive      = "console_live"
	sarifEpochZeroUTC    = "1970-01-01T00:00:00Z"

	maxSARIFFieldBytes   = 128
	maxSARIFMessageBytes = 512
	maxSARIFURISegments  = 8
	maxSARIFSegmentBytes = 64
	maxSARIFURIBytes     = 256
)

// SARIFLog is the top-level OASIS SARIF 2.1.0 log object compatible with GitHub
// Code Scanning, DefectDojo, Azure DevOps, and GitLab security dashboards.
type SARIFLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []SARIFRun `json:"runs"`
}

// SARIFRun represents one analysis run in a SARIF 2.1.0 log.
type SARIFRun struct {
	Tool        SARIFTool          `json:"tool"`
	Taxonomies  []SARIFTaxonomy    `json:"taxonomies"`
	Invocations []SARIFInvocation  `json:"invocations"`
	Results     []SARIFResult      `json:"results"`
	Properties  SARIFRunProperties `json:"properties"`
}

// SARIFTool identifies the analysis tool producing a SARIF run.
type SARIFTool struct {
	Driver SARIFToolDriver `json:"driver"`
}

// SARIFToolDriver describes the Ouroboros tool component and its 8 canonical rules.
type SARIFToolDriver struct {
	Name            string      `json:"name"`
	FullName        string      `json:"fullName"`
	Version         string      `json:"version"`
	SemanticVersion string      `json:"semanticVersion"`
	InformationURI  string      `json:"informationUri"`
	Rules           []SARIFRule `json:"rules"`
}

// SARIFRule is a SARIF reportingDescriptor defining one Ouroboros detection rule.
type SARIFRule struct {
	ID                   string                      `json:"id"`
	Name                 string                      `json:"name"`
	ShortDescription     SARIFMessage                `json:"shortDescription"`
	FullDescription      SARIFMessage                `json:"fullDescription"`
	Help                 SARIFMultiformatMessage     `json:"help"`
	HelpURI              string                      `json:"helpUri,omitempty"`
	DefaultConfiguration SARIFReportingConfiguration `json:"defaultConfiguration"`
	Properties           SARIFRuleProperties         `json:"properties"`
}

// SARIFReportingConfiguration specifies default severity level for a SARIF rule.
type SARIFReportingConfiguration struct {
	Level string `json:"level"`
}

// SARIFRuleProperties carries GitHub Code Scanning / SIEM severity metadata for a rule.
type SARIFRuleProperties struct {
	Tags             []string `json:"tags"`
	Precision        string   `json:"precision"`
	ProblemSeverity  string   `json:"problem.severity"`
	SecuritySeverity string   `json:"security-severity"`
}

// SARIFTaxonomy represents a classification taxonomy (MITRE ATT&CK v15.1) in a SARIF run.
type SARIFTaxonomy struct {
	Name             string       `json:"name"`
	Version          string       `json:"version"`
	Organization     string       `json:"organization"`
	InformationURI   string       `json:"informationUri,omitempty"`
	ShortDescription SARIFMessage `json:"shortDescription"`
	Taxa             []SARIFTaxon `json:"taxa"`
}

// SARIFTaxon describes one MITRE ATT&CK technique inside runs[0].taxonomies[0].taxa.
type SARIFTaxon struct {
	ID               string       `json:"id"`
	Name             string       `json:"name"`
	ShortDescription SARIFMessage `json:"shortDescription"`
	HelpURI          string       `json:"helpUri,omitempty"`
}

// SARIFInvocation records execution status, UTC window, and run KPIs.
type SARIFInvocation struct {
	ExecutionSuccessful bool                      `json:"executionSuccessful"`
	StartTimeUTC        string                    `json:"startTimeUtc"`
	EndTimeUTC          string                    `json:"endTimeUtc"`
	Properties          SARIFInvocationProperties `json:"properties"`
}

// SARIFInvocationProperties summarizes campaign, result, autonomy, and MITRE coverage.
type SARIFInvocationProperties struct {
	Source                   string `json:"source"`
	CampaignFilter           string `json:"campaignFilter"`
	CampaignsTotal           int    `json:"campaignsTotal"`
	ResultsTotal             int    `json:"resultsTotal"`
	AutonomousAgentsDetected int    `json:"autonomousAgentsDetected"`
	MITRETechniquesCovered   int    `json:"mitreTechniquesCovered"`
}

// SARIFRunProperties records Ouroboros SARIF schema metadata on runs[0].properties.
type SARIFRunProperties struct {
	SchemaVersion  string `json:"schemaVersion"`
	GeneratedAt    string `json:"generatedAt"`
	Source         string `json:"source"`
	CampaignFilter string `json:"campaignFilter"`
	CampaignsTotal int    `json:"campaignsTotal"`
	ResultsTotal   int    `json:"resultsTotal"`
	Truncated      bool   `json:"truncated"`
}

// SARIFResult represents a single deterministic active-defense finding in SARIF 2.1.0.
type SARIFResult struct {
	RuleID              string                              `json:"ruleId"`
	RuleIndex           int                                 `json:"ruleIndex"`
	Level               string                              `json:"level"`
	Kind                string                              `json:"kind"`
	Message             SARIFMessage                        `json:"message"`
	Locations           []SARIFLocation                     `json:"locations"`
	PartialFingerprints map[string]string                   `json:"partialFingerprints"`
	Taxa                []SARIFReportingDescriptorReference `json:"taxa"`
	Properties          SARIFResultProperties               `json:"properties"`
}

// SARIFMessage holds plain-text SARIF message content.
type SARIFMessage struct {
	Text string `json:"text"`
}

// SARIFMultiformatMessage holds plain-text and Markdown help content.
type SARIFMultiformatMessage struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

// SARIFLocation combines a decoy physical location with a campaign/worker logical location.
type SARIFLocation struct {
	PhysicalLocation SARIFPhysicalLocation  `json:"physicalLocation"`
	LogicalLocations []SARIFLogicalLocation `json:"logicalLocations"`
}

// SARIFPhysicalLocation identifies a canonical relative decoy URI and 1-based line anchor.
type SARIFPhysicalLocation struct {
	ArtifactLocation SARIFArtifactLocation `json:"artifactLocation"`
	Region           SARIFRegion           `json:"region"`
}

// SARIFArtifactLocation stores a sanitized relative decoy path URI.
type SARIFArtifactLocation struct {
	URI string `json:"uri"`
}

// SARIFRegion stores the 1-based line/step anchor for a SARIF physical location.
type SARIFRegion struct {
	StartLine int `json:"startLine"`
}

// SARIFLogicalLocation identifies the adversary campaign and worker owning a finding.
type SARIFLogicalLocation struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind"`
}

// SARIFReportingDescriptorReference references one MITRE ATT&CK taxon in runs[0].taxonomies[0].
type SARIFReportingDescriptorReference struct {
	ID            string                      `json:"id"`
	Index         int                         `json:"index"`
	ToolComponent SARIFToolComponentReference `json:"toolComponent"`
}

// SARIFToolComponentReference identifies the referenced taxonomy component.
type SARIFToolComponentReference struct {
	Name  string `json:"name"`
	Index int    `json:"index"`
}

// SARIFResultProperties carries Ouroboros campaign, worker, protocol, MITRE, and autonomy metadata.
type SARIFResultProperties struct {
	CampaignID        string   `json:"campaignId"`
	WorkerID          string   `json:"workerId"`
	SourceIP          string   `json:"sourceIp"`
	Protocol          string   `json:"protocol"`
	Protocols         []string `json:"protocols"`
	KillChainPhase    string   `json:"killChainPhase"`
	RecommendedTier   string   `json:"recommendedTier"`
	RecommendedAction string   `json:"recommendedAction"`
	HoneyTokenID      string   `json:"honeyTokenId"`
	TokenChannel      string   `json:"tokenChannel"`
	MITRETechniques   []string `json:"mitreTechniques"`
	AutonomyScore     int      `json:"autonomyScore"`
	Archetype         string   `json:"archetype"`
	FrictionLevel     int      `json:"frictionLevel"`
	EstADCR           float64  `json:"estAdcr"`
	SecuritySeverity  string   `json:"security-severity"`
	Timestamp         string   `json:"timestamp"`
}

type sarifRuleSpec struct {
	index            int
	id               string
	name             string
	level            string
	problemSeverity  string
	securitySeverity string
	precision        string
	shortDesc        string
	fullDesc         string
	helpText         string
	helpMarkdown     string
	tags             []string
}

var canonicalSARIFRules = []sarifRuleSpec{
	{
		index:            0,
		id:               "OURO-001",
		name:             "multi_worker_correlation",
		level:            "error",
		problemSeverity:  "error",
		securitySeverity: "9.5",
		precision:        "very-high",
		shortDesc:        "Cross-worker HoneyToken redemption correlation detected",
		fullDesc:         "A HoneyToken issued to one adversary worker was redeemed by a distinct worker or IP address, confirming coordinated multi-worker swarm activity without relying on cookies.",
		helpText:         "Contain all correlated source IPs and workers immediately (L4 contain), revoke any exposed real credentials matching the decoy channel, and pivot across the token lineage.",
		helpMarkdown:     "**Severity**: Critical (`9.5`)\n\nContain all correlated source IPs and workers immediately (`L4 contain`), audit production services matching the decoy channel, and block associated IOCs.",
		tags:             []string{"security", "active-defense", "honeypot", "swarm-correlation", "external/mitre/attack"},
	},
	{
		index:            1,
		id:               "OURO-002",
		name:             "deep_loop_engaged",
		level:            "error",
		problemSeverity:  "error",
		securitySeverity: "9.0",
		precision:        "very-high",
		shortDesc:        "Adversary reached deep causal labyrinth loop depth",
		fullDesc:         "The adversary navigated multiple chained decoy states to depth >= 4 inside the deterministic labyrinth, indicating persistent automated exploitation or cognitive trap engagement.",
		helpText:         "Maintain or escalate adaptive cognitive friction (L4 contain), export IOCs and Sigma rules, and review the campaign kill-chain timeline.",
		helpMarkdown:     "**Severity**: Critical (`9.0`)\n\nMaintain or escalate to `L4 contain`, export Sigma v2 rules and IOCs, and inspect the multi-step kill-chain timeline.",
		tags:             []string{"security", "active-defense", "honeypot", "deep-loop", "external/mitre/attack"},
	},
	{
		index:            2,
		id:               "OURO-003",
		name:             "autonomous_ai_agent_detected",
		level:            "error",
		problemSeverity:  "error",
		securitySeverity: "9.2",
		precision:        "high",
		shortDesc:        "Autonomous AI attack agent behavior detected",
		fullDesc:         "Multi-dimensional behavioral scoring across swarm coordination, stateful loop depth, AI/agent surface affinity, cross-protocol breadth, and machine cadence reached >= 60/100.",
		helpText:         "Apply cognitive trap friction (L3/L4), inspect AI discovery and MCP/agent_trap telemetry, and contain correlated swarm endpoints.",
		helpMarkdown:     "**Severity**: Critical (`9.2`)\n\nAutonomous AI agent score reached `>= 60/100`. Engage cognitive trap containment and review AI/MCP/cross-protocol lineage.",
		tags:             []string{"security", "active-defense", "honeypot", "autonomous-ai-agent", "external/mitre/attack"},
	},
	{
		index:            3,
		id:               "OURO-004",
		name:             "stateful_chain_pivot",
		level:            "error",
		problemSeverity:  "error",
		securitySeverity: "8.0",
		precision:        "very-high",
		shortDesc:        "Stateful causal chain pivot across decoy resources",
		fullDesc:         "The adversary advanced across dependent stateful decoy operations or pivoted laterally between decoy protocols using harvested context.",
		helpText:         "Review lateral movement edges, verify production segmentation between exposed protocols, and prepare L3/L4 escalation.",
		helpMarkdown:     "**Severity**: High (`8.0`)\n\nReview cross-protocol lateral movement edges and harden real infrastructure surfaces matching the targeted decoys.",
		tags:             []string{"security", "active-defense", "honeypot", "lateral-movement", "external/mitre/attack"},
	},
	{
		index:            4,
		id:               "OURO-005",
		name:             "honeytoken_redeemed",
		level:            "warning",
		problemSeverity:  "warning",
		securitySeverity: "7.5",
		precision:        "very-high",
		shortDesc:        "Ouroboros HoneyToken credential redeemed",
		fullDesc:         "A synthetic HMAC-signed HoneyToken previously planted in a decoy response was actively replayed against a decoy authentication or wire-protocol endpoint.",
		helpText:         "Trace the HoneyToken issuance channel, audit corresponding real credential stores, and shadow-divert or contain the redeeming source.",
		helpMarkdown:     "**Severity**: High/Warning (`7.5`)\n\nTrace the HoneyToken mint-to-redeem lineage and rotate any real credentials exposed through the same channel pattern.",
		tags:             []string{"security", "active-defense", "honeypot", "honeytoken-redemption", "external/mitre/attack"},
	},
	{
		index:            5,
		id:               "OURO-006",
		name:             "exploit_probe_captured",
		level:            "warning",
		problemSeverity:  "warning",
		securitySeverity: "6.8",
		precision:        "high",
		shortDesc:        "Active exploit or wire-protocol decoy probe captured",
		fullDesc:         "An adversary probed a high-interaction wire protocol decoy, control-plane lure, or submitted malformed/forged credentials.",
		helpText:         "Apply tarpit friction (L2), verify real production ports and services are not exposed, and ingest generated Sigma v2 rules.",
		helpMarkdown:     "**Severity**: Medium/Warning (`6.8`)\n\nVerify production ports for the targeted protocol are firewalled and deploy generated Sigma v2 rules to SIEM.",
		tags:             []string{"security", "active-defense", "honeypot", "exploit-probe", "external/mitre/attack"},
	},
	{
		index:            6,
		id:               "OURO-007",
		name:             "honeytoken_issued",
		level:            "note",
		problemSeverity:  "recommendation",
		securitySeverity: "3.5",
		precision:        "high",
		shortDesc:        "Synthetic HoneyToken credential issued to adversary",
		fullDesc:         "A deterministic synthetic HoneyToken was embedded in a decoy payload served to a probing client for downstream correlation tracking.",
		helpText:         "Monitor downstream redemption alerts across HTTP, cloud, and wire-protocol decoys for cross-worker or cross-protocol replay.",
		helpMarkdown:     "**Severity**: Low/Note (`3.5`)\n\nSynthetic HoneyToken issued. Watch for subsequent `OURO-005` (`honeytoken_redeemed`) or `OURO-001` (`multi_worker_correlation`) events.",
		tags:             []string{"security", "active-defense", "honeypot", "honeytoken-issued", "external/mitre/attack"},
	},
	{
		index:            7,
		id:               "OURO-008",
		name:             "recon_lure_hit",
		level:            "note",
		problemSeverity:  "recommendation",
		securitySeverity: "3.0",
		precision:        "medium",
		shortDesc:        "Reconnaissance lure or discovery trap accessed",
		fullDesc:         "A client requested a reconnaissance lure path (such as /.env, /.git, OpenAPI, actuator, or AI agent discovery trap).",
		helpText:         "Maintain baseline telemetry monitoring and correlate future requests from the same source IP or TLS JA4 fingerprint.",
		helpMarkdown:     "**Severity**: Low/Note (`3.0`)\n\nReconnaissance lure accessed. Continue monitoring for escalation into credential replay or lateral movement.",
		tags:             []string{"security", "active-defense", "honeypot", "reconnaissance", "external/mitre/attack"},
	},
}

var sarifRuleBySignal = map[string]sarifRuleSpec{
	"multi_worker_correlation":     canonicalSARIFRules[0],
	"deep_loop_engaged":            canonicalSARIFRules[1],
	"autonomous_ai_agent_detected": canonicalSARIFRules[2],
	"stateful_chain_pivot":         canonicalSARIFRules[3],
	"honeytoken_redeemed":          canonicalSARIFRules[4],
	"exploit_probe_captured":       canonicalSARIFRules[5],
	"honeytoken_issued":            canonicalSARIFRules[6],
	"recon_lure_hit":               canonicalSARIFRules[7],
}

var sarifMITREIndexByID = func() map[string]int {
	m := make(map[string]int, len(graphMITRECatalog))
	for i, spec := range graphMITRECatalog {
		m[spec.id] = i
	}
	return m
}()

// SetSARIFRateLimit configures the fixed-window rate limit for
// GET|HEAD /control/export/sarif.json. Non-positive values clamp to defaults
// (60 req / 10s).
func (c *Console) SetSARIFRateLimit(limit int, window time.Duration) {
	if c == nil {
		return
	}
	if limit <= 0 {
		limit = defaultSARIFRateLimit
	}
	if window <= 0 {
		window = defaultSARIFRateWindow
	}
	c.sarifLimiter.configure(limit, window)
}

// parseSARIFQuery validates raw query parameters for GET|HEAD /control/export/sarif.json
// using strict byte-level checks (zero regular expressions). Only an empty query
// or a single ?campaign=<id> parameter (<= 160 bytes total) is accepted.
func parseSARIFQuery(rawQuery string) (string, error) {
	if rawQuery == "" {
		return "", nil
	}
	if len(rawQuery) > maxSARIFQueryBytes {
		return "", errors.New("sarif query exceeds maximum length")
	}
	for i := 0; i < len(rawQuery); i++ {
		b := rawQuery[i]
		if b <= 0x20 || b >= 0x7f || b == '?' || b == ';' || b == '%' || b == '+' || b == '&' {
			return "", errors.New("sarif query contains disallowed character")
		}
	}
	key, val, ok := strings.Cut(rawQuery, "=")
	if !ok || key != "campaign" || val == "" || strings.ContainsRune(val, '=') {
		return "", errors.New("invalid sarif query parameter")
	}
	if !isValidCampaignFilter(val) {
		return "", errors.New("invalid campaign filter")
	}
	return val, nil
}

func sarifQueryHash(campaignFilter string) string {
	sum := sha256.Sum256([]byte("campaign=" + campaignFilter))
	return hex.EncodeToString(sum[:8])
}

// handleSARIFExport serves GET|HEAD /control/export/sarif.json with a strict
// 6-stage security pipeline:
//  1. Method check: GET and HEAD only (else 405 + Allow: GET, HEAD; zero SARIF headers)
//  2. Request hygiene: reject ForceQuery, IsAbs, RawPath, non-zero body/TE (400)
//  3. Pre-Auth: c.authorize(w, r) strictly before rate limit, query parse, or ETag (401/403)
//  4. Dedicated zero-goroutine rate limiter: 60 req / 10s default (429 + Retry-After: 1; HEAD has no body)
//  5. Strict byte-level query validation (no regex): empty or single ?campaign=<id> (400)
//  6. Single Store.SnapshotSince + query-scoped weak ETag W/"sarif-v1-<qhash8>-<snapStamp>" / 304,
//     OASIS SARIF 2.1.0 headers, and GET-200-only body write + sarifExports counter increment.
func (c *Console) handleSARIFExport(w http.ResponseWriter, r *http.Request) {
	h := w.Header()

	// 1. Method gate (GET | HEAD only).
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	// 2. Request hygiene checks.
	if r.URL.ForceQuery || r.URL.IsAbs() || r.URL.RawPath != "" || r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	// 3. Pre-Auth: strictly precede rate limit, query parsing, and ETag exposure.
	if !c.authorize(w, r) {
		return
	}

	// 4. Dedicated zero-goroutine fixed-window rate limiter.
	if !c.sarifLimiter.allow(time.Now()) {
		h.Set("Retry-After", "1")
		h.Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusTooManyRequests)
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, `{"error":"rate_limit_exceeded"}`+"\n")
		}
		return
	}

	// 5. Strict byte-level single-parameter query validation (optional ?campaign=<id>).
	campaignFilter, err := parseSARIFQuery(r.URL.RawQuery)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	// 6. Single Store.SnapshotSince + query-scoped weak ETag / 304 + SARIF 2.1.0 render.
	qhash := sarifQueryHash(campaignFilter)
	prefix := "sarif-v1-" + qhash + "-"
	prior := validator(r.Header)
	priorSnap := ""
	if strings.HasPrefix(prior, prefix) {
		priorSnap = strings.TrimPrefix(prior, prefix)
	}

	snap, snapStamp, changed := c.store.SnapshotSince(priorSnap)
	sarifTag := prefix + snapStamp
	h.Set("ETag", `W/"`+sarifTag+`"`)
	if !changed && prior == sarifTag {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	body, resultCount, err := RenderSARIFFromSnapshot(snap, campaignFilter)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	h.Set("Content-Type", SARIFMediaType)
	h.Set("Content-Disposition", `attachment; filename="ouroboros-active-defense.sarif.json"`)
	h.Set("Content-Length", strconv.Itoa(len(body)))
	h.Set("X-Ouroboros-SARIF-Results", strconv.Itoa(resultCount))

	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(body)
	c.sarifExports.Add(1)
}

type liveSARIFFindingCandidate struct {
	rule            sarifRuleSpec
	campaignID      string
	workerID        string
	sourceIP        string
	protocol        string
	protocols       []string
	rawPath         string
	routeKind       string
	startLine       int
	killChainPhase  string
	recommendedTier string
	recommendedAct  string
	honeyTokenID    string
	tokenChannel    string
	mitreTechniques []string
	autonomyScore   int
	archetype       string
	frictionLevel   int
	estADCR         float64
	timestamp       string
	messageText     string
}

// BuildSARIFFromSnapshot constructs a 100% deterministic OASIS SARIF 2.1.0 log
// from a live engine.Snapshot without mutating its input. Autonomous AI agent
// findings (OURO-003) are derived directly from engine.ClassifyAgentProfiles(snap, campaignFilter).
// All JSON slice fields are initialized as non-nil so they always serialize as [].
func BuildSARIFFromSnapshot(snap engine.Snapshot, campaignFilter string) SARIFLog {
	filter := sanitizeSARIFText(campaignFilter, maxSARIFQueryBytes)
	filtered := filterSnapshotForEvidence(snap, filter)
	profilesRep := engine.ClassifyAgentProfiles(snap, filter)
	tl := BuildTimelineFromSnapshot(filtered, TimelineOptions{
		CampaignID: filter,
		Limit:      MaxTimelineLimit,
	})

	genAt := formatSARIFTime(snap.At, formatSARIFTime(snap.Started, sarifEpochZeroUTC))

	// Compute invocation UTC window from filtered campaign/event/signal timestamps.
	var minT, maxT time.Time
	observeTime := func(t time.Time) {
		u := clampSARIFTime(t)
		if u.IsZero() {
			return
		}
		if minT.IsZero() || u.Before(minT) {
			minT = u
		}
		if maxT.IsZero() || u.After(maxT) {
			maxT = u
		}
	}
	for _, c := range filtered.Recent {
		observeTime(c.Start)
		observeTime(c.Last)
	}
	for _, c := range filtered.Active {
		observeTime(c.Start)
		observeTime(c.Last)
	}
	for _, ev := range filtered.Events {
		observeTime(ev.At)
	}
	for _, sig := range filtered.Signals.Items {
		observeTime(sig.At)
	}
	startUTC := genAt
	endUTC := genAt
	if !minT.IsZero() {
		startUTC = minT.UTC().Format(time.RFC3339)
		endUTC = maxT.UTC().Format(time.RFC3339)
		if maxT.Before(minT) {
			endUTC = startUTC
		}
	}

	// Index profiles, campaign summaries, events, signals, and token lineages.
	profileByCamp := make(map[string]engine.AgentProfile, len(profilesRep.Profiles))
	autonomousCount := 0
	campIDSet := make(map[string]bool, len(filtered.Active)+len(filtered.Recent)+len(profilesRep.Profiles))
	for _, p := range profilesRep.Profiles {
		cid := p.CampaignID
		if cid == "" {
			continue
		}
		if filter != "" && cid != filter {
			continue
		}
		profileByCamp[cid] = p
		campIDSet[cid] = true
		if p.Autonomous {
			autonomousCount++
		}
	}

	campByID := make(map[string]engine.CampaignSummary, len(filtered.Active)+len(filtered.Recent))
	for _, c := range filtered.Recent {
		if c.ID == "" || (filter != "" && c.ID != filter) {
			continue
		}
		campByID[c.ID] = c
		campIDSet[c.ID] = true
	}
	for _, c := range filtered.Active {
		if c.ID == "" || (filter != "" && c.ID != filter) {
			continue
		}
		campByID[c.ID] = c
		campIDSet[c.ID] = true
	}

	eventsByCamp := make(map[string][]engine.Event)
	for _, ev := range filtered.Events {
		cid := ev.CampaignID
		if cid == "" {
			cid = "unattributed"
		}
		if filter != "" && cid != filter {
			continue
		}
		eventsByCamp[cid] = append(eventsByCamp[cid], ev)
		campIDSet[cid] = true
	}

	signalsByCamp := make(map[string][]engine.Signal)
	for _, sig := range filtered.Signals.Items {
		cid := sig.CampaignID
		if cid == "" {
			cid = "unattributed"
		}
		if filter != "" && cid != filter {
			continue
		}
		signalsByCamp[cid] = append(signalsByCamp[cid], sig)
		campIDSet[cid] = true
	}

	tokenChanByKey := make(map[string]string, len(tl.TokenLineages))
	tokenOriginByKey := make(map[string]string, len(tl.TokenLineages))
	for _, lin := range tl.TokenLineages {
		if lin.TokenID == "" {
			continue
		}
		cid := lin.CampaignID
		if cid == "" {
			cid = "unattributed"
		}
		k := cid + "\x00" + lin.TokenID
		if lin.Channel != "" {
			tokenChanByKey[k] = lin.Channel
		}
		if lin.MintedBy != "" {
			tokenOriginByKey[k] = lin.MintedBy
		}
	}
	for cid, c := range campByID {
		for _, tok := range c.Tokens {
			if tok.TokenID == "" {
				continue
			}
			k := cid + "\x00" + tok.TokenID
			if tok.Channel != "" {
				if _, exists := tokenChanByKey[k]; !exists {
					tokenChanByKey[k] = tok.Channel
				}
			}
			if tok.OriginWorkerID != "" {
				if _, exists := tokenOriginByKey[k]; !exists {
					tokenOriginByKey[k] = tok.OriginWorkerID
				}
			}
		}
	}

	tlStepByMatch := make(map[string]int, len(tl.Events))
	for _, ev := range tl.Events {
		cid := ev.CampaignID
		if cid == "" {
			cid = "unattributed"
		}
		k1 := cid + "\x00" + ev.WorkerID + "\x00" + ev.TokenID + "\x00" + ev.Protocol
		if _, exists := tlStepByMatch[k1]; !exists && ev.Step >= 1 {
			tlStepByMatch[k1] = ev.Step
		}
		k2 := cid + "\x00" + ev.WorkerID + "\x00" + ev.Protocol
		if _, exists := tlStepByMatch[k2]; !exists && ev.Step >= 1 {
			tlStepByMatch[k2] = ev.Step
		}
	}

	campIDs := make([]string, 0, len(campIDSet))
	for cid := range campIDSet {
		campIDs = append(campIDs, cid)
	}
	slices.Sort(campIDs)

	candidates := make([]liveSARIFFindingCandidate, 0, len(campIDs)*4)
	for _, cid := range campIDs {
		camp, hasCamp := campByID[cid]
		prof, hasProf := profileByCamp[cid]
		campFindings := extractLiveCampaignSARIFFindings(
			cid,
			camp,
			hasCamp,
			prof,
			hasProf,
			eventsByCamp[cid],
			signalsByCamp[cid],
			tokenChanByKey,
			tokenOriginByKey,
			tlStepByMatch,
			genAt,
		)
		candidates = append(candidates, campFindings...)
	}

	// Deduplicate by canonical ouroborosFindingFingerprint/v1.
	byFingerprint := make(map[string]SARIFResult, len(candidates))
	results := make([]SARIFResult, 0, len(candidates))
	for _, cand := range candidates {
		res := buildLiveSARIFResult(cand, genAt)
		fp := res.PartialFingerprints["ouroborosFindingFingerprint/v1"]
		if _, exists := byFingerprint[fp]; exists {
			continue
		}
		byFingerprint[fp] = res
		results = append(results, res)
	}

	// Deterministic sort: (severityRank desc, campaignId asc, ruleId asc, fingerprint asc).
	slices.SortFunc(results, compareSARIFResults)

	truncated := false
	if len(results) > MaxSARIFResults {
		results = results[:MaxSARIFResults]
		truncated = true
	}

	coveredMITRE := make(map[string]bool, len(graphMITRECatalog))
	for _, res := range results {
		for _, tx := range res.Taxa {
			if _, ok := sarifMITREIndexByID[tx.ID]; ok {
				coveredMITRE[tx.ID] = true
			}
		}
	}

	campaignsTotal := len(campIDs)

	run := SARIFRun{
		Tool: SARIFTool{
			Driver: SARIFToolDriver{
				Name:            sarifToolName,
				FullName:        sarifToolFullName,
				Version:         SARIFProductVersion,
				SemanticVersion: SARIFSemanticVersion,
				InformationURI:  sarifInformationURI,
				Rules:           buildCanonicalSARIFRules(),
			},
		},
		Taxonomies: []SARIFTaxonomy{
			buildCanonicalMITRETaxonomy(),
		},
		Invocations: []SARIFInvocation{
			{
				ExecutionSuccessful: true,
				StartTimeUTC:        startUTC,
				EndTimeUTC:          endUTC,
				Properties: SARIFInvocationProperties{
					Source:                   sarifSourceLive,
					CampaignFilter:           filter,
					CampaignsTotal:           campaignsTotal,
					ResultsTotal:             len(results),
					AutonomousAgentsDetected: autonomousCount,
					MITRETechniquesCovered:   len(coveredMITRE),
				},
			},
		},
		Results: results,
		Properties: SARIFRunProperties{
			SchemaVersion:  SARIFSchemaVersion,
			GeneratedAt:    genAt,
			Source:         sarifSourceLive,
			CampaignFilter: filter,
			CampaignsTotal: campaignsTotal,
			ResultsTotal:   len(results),
			Truncated:      truncated,
		},
	}

	return SARIFLog{
		Schema:  SARIFSchemaURI,
		Version: SARIFVersion,
		Runs:    []SARIFRun{run},
	}
}

// RenderSARIFFromSnapshot builds an OASIS SARIF 2.1.0 document from snap and
// campaignFilter, encoding it as deterministic 2-space indented JSON with
// SetEscapeHTML(false) and a trailing LF. It returns the JSON bytes and emitted
// result count.
func RenderSARIFFromSnapshot(snap engine.Snapshot, campaignFilter string) ([]byte, int, error) {
	doc := BuildSARIFFromSnapshot(snap, campaignFilter)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, 0, fmt.Errorf("console: encode SARIF 2.1.0: %w", err)
	}
	count := 0
	if len(doc.Runs) > 0 {
		count = len(doc.Runs[0].Results)
	}
	return buf.Bytes(), count, nil
}

func extractLiveCampaignSARIFFindings(
	cid string,
	camp engine.CampaignSummary,
	hasCamp bool,
	prof engine.AgentProfile,
	hasProf bool,
	campEvents []engine.Event,
	campSignals []engine.Signal,
	tokenChanByKey map[string]string,
	tokenOriginByKey map[string]string,
	tlStepByMatch map[string]int,
	genAt string,
) []liveSARIFFindingCandidate {
	type liveEventAnchor struct {
		ev    engine.Event
		proto string
		techs []string
		step  int
	}

	eventsBySeq := make(map[uint64]liveEventAnchor, len(campEvents))
	eventsByTokenWorker := make(map[string]liveEventAnchor)
	eventsByToken := make(map[string]liveEventAnchor)
	eventsByWorker := make(map[string]liveEventAnchor)
	var latestEvent liveEventAnchor
	hasAnyEvent := false

	campMITRESet := make(map[string]bool, 8)
	campProtoSet := make(map[string]bool, 4)

	resolveTokChan := func(tokID, rk, rawPath, proto string) string {
		if tokID != "" {
			if ch := tokenChanByKey[cid+"\x00"+tokID]; ch != "" {
				return ch
			}
		}
		return inferTimelineChannel(rk, rawPath, proto)
	}

	for idx, ev := range campEvents {
		proto := normalizeGraphProtocol(ev)
		if proto != "" {
			campProtoSet[proto] = true
		}
		hits := matchGraphMITRE(ev.RouteKind, ev.Method, ev.Path, ev.UserAgent, ev.TokenAction, "", ev.Signals, nil, "")
		techs := make([]string, 0, len(hits)+1)
		for _, h := range hits {
			techs = append(techs, h.id)
		}
		if ev.HoneyTokenID != "" {
			if ch := resolveTokChan(ev.HoneyTokenID, ev.RouteKind, ev.Path, proto); ch != "" {
				if chMITRE := channelToGraphMITRE(ch); chMITRE != "" {
					techs = append(techs, chMITRE)
				}
			}
			if ev.TokenAction == "issued" && ev.WorkerID != "" {
				k := cid + "\x00" + ev.HoneyTokenID
				if _, exists := tokenOriginByKey[k]; !exists {
					tokenOriginByKey[k] = ev.WorkerID
				}
			}
		}
		techs = filterCanonicalSARIFMITRE(techs)
		for _, id := range techs {
			campMITRESet[id] = true
		}

		step := resolveLiveEventStartLine(cid, ev, proto, idx, tlStepByMatch)
		anchor := liveEventAnchor{ev: ev, proto: proto, techs: techs, step: step}
		hasAnyEvent = true
		latestEvent = anchor
		if ev.Seq > 0 {
			eventsBySeq[ev.Seq] = anchor
		}
		if ev.WorkerID != "" {
			eventsByWorker[ev.WorkerID] = anchor
		}
		if ev.HoneyTokenID != "" {
			eventsByToken[ev.HoneyTokenID] = anchor
			if ev.WorkerID != "" {
				eventsByTokenWorker[ev.HoneyTokenID+"\x00"+ev.WorkerID] = anchor
			}
		}
	}

	if hasCamp {
		for _, tok := range camp.Tokens {
			if tok.Channel != "" {
				if p := channelToGraphProtocol(tok.Channel); p != "" {
					campProtoSet[p] = true
				}
				if m := channelToGraphMITRE(tok.Channel); m != "" {
					campMITRESet[m] = true
				}
			}
			if tok.RedeemedCount > 0 {
				campMITRESet["T1078"] = true
			}
		}
	}
	if hasProf {
		for _, p := range prof.Protocols {
			if sp := sanitizeSARIFProto(p); sp != "" {
				campProtoSet[sp] = true
			}
		}
	}

	campProtos := sortedNonNilKeys(campProtoSet)
	campMITRE := filterCanonicalSARIFMITRE(sortedNonNilKeys(campMITRESet))

	// Campaign assessment attributes driven directly by engine.ClassifyAgentProfiles.
	autonomyScore := 0
	archetype := engine.ArchetypeOpportunisticProbe
	frictionLevel := 0
	recTier := "L1"
	recAct := "observe"
	estADCR := 0.0
	workerCount := 0
	maxDepth := 0
	if hasCamp {
		workerCount = max(camp.WorkerCount, len(camp.Workers))
		maxDepth = max(0, camp.Depth)
		estADCR = sanitizeFiniteNonNegFloat(camp.Meter.EstADCR)
		switch {
		case camp.Correlations > 0 || camp.Cycles > 0 || camp.Depth >= 4:
			recTier = "L4"
		case camp.Depth > 0 || camp.Mutations > 0 || camp.TokensRedeemed > 0:
			recTier = "L3"
		case camp.Probes > 0:
			recTier = "L2"
		}
		recAct = sarifActionForTier(recTier)
	}
	if hasProf {
		autonomyScore = clampSARIFInt(prof.AutonomyScore, 100)
		if prof.Archetype != "" {
			archetype = prof.Archetype
		}
		frictionLevel = clampSARIFInt(int(prof.FrictionLevel), 3)
		if prof.RecommendedTier != "" {
			recTier = prof.RecommendedTier
		}
		if prof.RecommendedAction != "" {
			recAct = prof.RecommendedAction
		} else {
			recAct = sarifActionForTier(recTier)
		}
		estADCR = sanitizeFiniteNonNegFloat(prof.EstADCR)
		if prof.WorkerCount > workerCount {
			workerCount = prof.WorkerCount
		}
		if prof.Depth > maxDepth {
			maxDepth = prof.Depth
		}
	}

	// Default campaign fallback worker/IP/protocol/path/timestamp.
	defaultWorker := "unknown"
	defaultIP := ""
	defaultProto := "http"
	defaultPath := ""
	defaultRoute := ""
	defaultTS := genAt
	if hasCamp {
		defaultTS = formatSARIFTime(camp.Last, formatSARIFTime(camp.Start, genAt))
	}
	if hasAnyEvent {
		if latestEvent.ev.WorkerID != "" {
			defaultWorker = latestEvent.ev.WorkerID
		}
		if latestEvent.ev.IP != "" {
			defaultIP = latestEvent.ev.IP
		}
		if latestEvent.proto != "" {
			defaultProto = latestEvent.proto
		}
		defaultPath = latestEvent.ev.Path
		defaultRoute = latestEvent.ev.RouteKind
		if !latestEvent.ev.At.IsZero() {
			defaultTS = formatSARIFTime(latestEvent.ev.At, defaultTS)
		}
	} else if hasCamp && len(camp.Workers) > 0 {
		w := camp.Workers[len(camp.Workers)-1]
		if w.ID != "" {
			defaultWorker = w.ID
		}
		if w.IP != "" {
			defaultIP = w.IP
		}
		if len(campProtos) > 0 {
			defaultProto = campProtos[0]
		}
	} else if len(campProtos) > 0 {
		defaultProto = campProtos[0]
	}

	emittedRules := make(map[string]bool, 8)
	dedupKeys := make(map[string]bool, 16)
	var out []liveSARIFFindingCandidate

	addCandidate := func(rule sarifRuleSpec, wid, ip, proto, rawPath, rk string, startLine int, tokID, tokAction, ts, summary string, techs []string) {
		if wid == "" {
			wid = defaultWorker
		}
		if ip == "" {
			ip = defaultIP
		}
		if proto == "" {
			proto = defaultProto
		}
		uri := buildSARIFArtifactURI(proto, rawPath, rk)
		if startLine < 1 {
			startLine = 1
		}

		var dkey string
		switch rule.id {
		case "OURO-003":
			dkey = rule.id + "\x00" + cid
		case "OURO-001", "OURO-005", "OURO-007":
			if tokID != "" {
				dkey = rule.id + "\x00" + cid + "\x00" + wid + "\x00" + tokID
			} else {
				dkey = rule.id + "\x00" + cid + "\x00" + wid + "\x00" + uri
			}
		default:
			dkey = rule.id + "\x00" + cid + "\x00" + wid + "\x00" + uri
		}
		if dedupKeys[dkey] {
			return
		}
		dedupKeys[dkey] = true
		emittedRules[rule.name] = true

		canonicalTechs := filterCanonicalSARIFMITRE(techs)
		if len(canonicalTechs) == 0 && rule.id == "OURO-003" {
			canonicalTechs = slices.Clone(campMITRE)
		}
		if len(canonicalTechs) == 0 {
			switch rule.id {
			case "OURO-001", "OURO-005":
				canonicalTechs = []string{"T1078"}
			case "OURO-008":
				canonicalTechs = []string{"T1595"}
			}
		}

		phase, _ := resolveTimelinePhase(canonicalTechs, proto, rk, tokAction, rule.name)
		tokChan := ""
		if tokID != "" {
			tokChan = resolveTokChan(tokID, rk, rawPath, proto)
		}

		msg := sanitizeSARIFText(redactSensitiveSARIFText(summary), maxSARIFMessageBytes)
		if msg == "" {
			msg = synthesizeLiveSARIFMessage(rule, cid, wid, proto, uri, tokID, autonomyScore, archetype)
		}

		out = append(out, liveSARIFFindingCandidate{
			rule:            rule,
			campaignID:      cid,
			workerID:        wid,
			sourceIP:        ip,
			protocol:        proto,
			protocols:       slices.Clone(campProtos),
			rawPath:         rawPath,
			routeKind:       rk,
			startLine:       startLine,
			killChainPhase:  phase,
			recommendedTier: recTier,
			recommendedAct:  recAct,
			honeyTokenID:    tokID,
			tokenChannel:    tokChan,
			mitreTechniques: canonicalTechs,
			autonomyScore:   autonomyScore,
			archetype:       archetype,
			frictionLevel:   frictionLevel,
			estADCR:         estADCR,
			timestamp:       formatSARIFTimeStr(ts, defaultTS),
			messageText:     msg,
		})
	}

	// Pass A: Explicit signals in filtered.Signals.Items.
	for idx, sig := range campSignals {
		rule, ok := sarifRuleBySignal[strings.ToLower(strings.TrimSpace(sig.Rule))]
		if !ok {
			continue
		}
		wid := sig.WorkerID
		ip := sig.IP
		proto := ""
		rawPath := ""
		rk := ""
		method := ""
		ua := ""
		tokAct := ""
		startLine := idx + 1
		if sig.EventSeq > 0 && sig.EventSeq <= 1_000_000_000 {
			startLine = int(sig.EventSeq)
		} else if sig.Seq > 0 && sig.Seq <= 1_000_000_000 {
			startLine = int(sig.Seq)
		}
		var techs []string

		var anchor liveEventAnchor
		foundAnchor := false
		if sig.EventSeq > 0 {
			if a, exists := eventsBySeq[sig.EventSeq]; exists {
				anchor, foundAnchor = a, true
			}
		}
		if !foundAnchor && sig.HoneyTokenID != "" && wid != "" {
			if a, exists := eventsByTokenWorker[sig.HoneyTokenID+"\x00"+wid]; exists {
				anchor, foundAnchor = a, true
			}
		}
		if !foundAnchor && sig.HoneyTokenID != "" {
			if a, exists := eventsByToken[sig.HoneyTokenID]; exists {
				anchor, foundAnchor = a, true
			}
		}
		if !foundAnchor && wid != "" {
			if a, exists := eventsByWorker[wid]; exists {
				anchor, foundAnchor = a, true
			}
		}
		if foundAnchor {
			proto = anchor.proto
			rawPath = anchor.ev.Path
			rk = anchor.ev.RouteKind
			method = anchor.ev.Method
			ua = anchor.ev.UserAgent
			tokAct = anchor.ev.TokenAction
			if ip == "" {
				ip = anchor.ev.IP
			}
			if wid == "" {
				wid = anchor.ev.WorkerID
			}
			if anchor.step >= 1 {
				startLine = anchor.step
			}
			techs = slices.Clone(anchor.techs)
		}

		if tokAct == "" {
			switch rule.name {
			case "honeytoken_issued":
				tokAct = "issued"
			case "honeytoken_redeemed", "multi_worker_correlation":
				tokAct = "redeemed"
			}
		}

		var extraPaths []string
		for _, ep := range sig.Evidence {
			if ep.Object != "" {
				extraPaths = append(extraPaths, ep.Object)
			}
		}
		sigHits := matchGraphMITRE(rk, method, rawPath, ua, tokAct, sig.Rule, nil, extraPaths, sig.Summary)
		for _, h := range sigHits {
			techs = append(techs, h.id)
		}
		if sig.HoneyTokenID != "" {
			if ch := resolveTokChan(sig.HoneyTokenID, rk, rawPath, proto); ch != "" {
				if chMITRE := channelToGraphMITRE(ch); chMITRE != "" {
					techs = append(techs, chMITRE)
				}
			}
		}

		addCandidate(rule, wid, ip, proto, rawPath, rk, startLine, sig.HoneyTokenID, tokAct, formatSARIFTime(sig.At, defaultTS), sig.Summary, techs)
	}

	// Pass B: Event records in filtered.Events.
	for idx, ev := range campEvents {
		anchor, ok := eventsBySeq[ev.Seq]
		var proto string
		var techs []string
		var startLine int
		if ok && ev.Seq > 0 {
			proto = anchor.proto
			techs = anchor.techs
			startLine = anchor.step
		} else {
			proto = normalizeGraphProtocol(ev)
			hits := matchGraphMITRE(ev.RouteKind, ev.Method, ev.Path, ev.UserAgent, ev.TokenAction, "", ev.Signals, nil, "")
			for _, h := range hits {
				techs = append(techs, h.id)
			}
			techs = filterCanonicalSARIFMITRE(techs)
			startLine = resolveLiveEventStartLine(cid, ev, proto, idx, tlStepByMatch)
		}

		tokAct := strings.ToLower(strings.TrimSpace(ev.TokenAction))
		rk := strings.ToLower(strings.TrimSpace(ev.RouteKind))
		evTS := formatSARIFTime(ev.At, defaultTS)

		// Honor any signal rules attached directly to ev.Signals.
		for _, sigName := range ev.Signals {
			if rule, exists := sarifRuleBySignal[strings.ToLower(strings.TrimSpace(sigName))]; exists {
				addCandidate(rule, ev.WorkerID, ev.IP, proto, ev.Path, ev.RouteKind, startLine, ev.HoneyTokenID, tokAct, evTS, "", techs)
			}
		}

		if tokAct == "redeemed" {
			if ev.HoneyTokenID != "" {
				origin := tokenOriginByKey[cid+"\x00"+ev.HoneyTokenID]
				if origin != "" && ev.WorkerID != "" && origin != ev.WorkerID {
					addCandidate(canonicalSARIFRules[0], ev.WorkerID, ev.IP, proto, ev.Path, ev.RouteKind, startLine, ev.HoneyTokenID, "redeemed", evTS, "", techs)
				}
			}
			addCandidate(canonicalSARIFRules[4], ev.WorkerID, ev.IP, proto, ev.Path, ev.RouteKind, startLine, ev.HoneyTokenID, "redeemed", evTS, "", techs)
		}
		if ev.Depth >= 4 {
			addCandidate(canonicalSARIFRules[1], ev.WorkerID, ev.IP, proto, ev.Path, ev.RouteKind, startLine, ev.HoneyTokenID, tokAct, evTS, "", techs)
		} else if ev.Depth >= 2 && (tokAct == "redeemed" || len(campProtos) >= 2 || slices.Contains(ev.Signals, engine.SignalStatefulChainPivot)) {
			addCandidate(canonicalSARIFRules[3], ev.WorkerID, ev.IP, proto, ev.Path, ev.RouteKind, startLine, ev.HoneyTokenID, tokAct, evTS, "", techs)
		}
		if isTimelineProbeRoute(ev.RouteKind) || tokAct == "invalid" || slices.Contains(ev.Signals, engine.SignalExploitProbeCaptured) {
			addCandidate(canonicalSARIFRules[5], ev.WorkerID, ev.IP, proto, ev.Path, ev.RouteKind, startLine, ev.HoneyTokenID, tokAct, evTS, "", techs)
		}
		if tokAct == "issued" {
			addCandidate(canonicalSARIFRules[6], ev.WorkerID, ev.IP, proto, ev.Path, ev.RouteKind, startLine, ev.HoneyTokenID, "issued", evTS, "", techs)
		}
		if strings.HasPrefix(rk, "recon_") || strings.HasPrefix(rk, "agent_trap_") || rk == "labyrinth_git" || strings.HasPrefix(rk, "labyrinth_s3_") || slices.Contains(techs, "T1595") {
			addCandidate(canonicalSARIFRules[7], ev.WorkerID, ev.IP, proto, ev.Path, ev.RouteKind, startLine, ev.HoneyTokenID, tokAct, evTS, "", techs)
		}
	}

	// Pass C: Campaign-summary fallbacks for ring-wrapped or summary-only snapshots.
	defaultTok := ""
	if hasCamp && len(camp.Tokens) > 0 {
		defaultTok = camp.Tokens[0].TokenID
	}
	defaultStep := 1
	if hasAnyEvent && latestEvent.step >= 1 {
		defaultStep = latestEvent.step
	}
	if hasCamp {
		if camp.Correlations > 0 && !emittedRules["multi_worker_correlation"] {
			addCandidate(canonicalSARIFRules[0], defaultWorker, defaultIP, defaultProto, defaultPath, defaultRoute, defaultStep, defaultTok, "redeemed", defaultTS, "", campMITRE)
		}
		if (camp.Depth >= 4 || camp.Cycles > 0) && !emittedRules["deep_loop_engaged"] {
			addCandidate(canonicalSARIFRules[1], defaultWorker, defaultIP, defaultProto, defaultPath, defaultRoute, max(defaultStep, camp.Depth), defaultTok, "", defaultTS, "", campMITRE)
		}
		if camp.TokensRedeemed > 0 && !emittedRules["honeytoken_redeemed"] {
			addCandidate(canonicalSARIFRules[4], defaultWorker, defaultIP, defaultProto, defaultPath, defaultRoute, defaultStep, defaultTok, "redeemed", defaultTS, "", campMITRE)
		}
		if camp.Probes > 0 && !emittedRules["exploit_probe_captured"] {
			addCandidate(canonicalSARIFRules[5], defaultWorker, defaultIP, defaultProto, defaultPath, defaultRoute, defaultStep, defaultTok, "", defaultTS, "", campMITRE)
		}
		if camp.TokensIssued > 0 && !emittedRules["honeytoken_issued"] {
			addCandidate(canonicalSARIFRules[6], defaultWorker, defaultIP, defaultProto, defaultPath, defaultRoute, defaultStep, defaultTok, "issued", defaultTS, "", campMITRE)
		}
	}

	// Pass D: OURO-003 Autonomous AI Agent detection directly from engine.ClassifyAgentProfiles.
	if hasProf && prof.Autonomous {
		bestProto := defaultProto
		for _, preferred := range []string{"mcp", "agent_trap", "ai_gateway", "kafka", "mongodb"} {
			if slices.Contains(campProtos, preferred) {
				bestProto = preferred
				break
			}
		}
		autoMsg := fmt.Sprintf("Autonomous AI agent detected in campaign %s (autonomy_score=%d/100, archetype=%s, workers=%d, protocols=%s, max_depth=%d)",
			cid, autonomyScore, archetype, workerCount, strings.Join(campProtos, ","), maxDepth)
		addCandidate(canonicalSARIFRules[2], defaultWorker, defaultIP, bestProto, defaultPath, defaultRoute, max(defaultStep, maxDepth), defaultTok, "", defaultTS, autoMsg, campMITRE)
	}

	return out
}

func buildLiveSARIFResult(cand liveSARIFFindingCandidate, genAt string) SARIFResult {
	cid := sanitizeSARIFText(cand.campaignID, maxSARIFFieldBytes)
	if cid == "" {
		cid = "unattributed"
	}
	wid := sanitizeSARIFText(cand.workerID, maxSARIFFieldBytes)
	if wid == "" {
		wid = "unknown"
	}
	proto := sanitizeSARIFProto(cand.protocol)
	uri := buildSARIFArtifactURI(proto, cand.rawPath, cand.routeKind)
	startLine := max(1, cand.startLine)
	tokID := sanitizeSARIFText(cand.honeyTokenID, maxSARIFFieldBytes)
	tokChan := sanitizeSARIFText(cand.tokenChannel, 64)
	sourceIP := sanitizeSARIFText(cand.sourceIP, 64)
	phase := sanitizeSARIFText(cand.killChainPhase, 64)
	if phase == "" {
		phase = "reconnaissance"
	}
	recTier := strings.ToUpper(strings.TrimSpace(cand.recommendedTier))
	if sarifTierRank(recTier) == 0 {
		recTier = sarifRuleConfidenceTier(cand.rule.name)
	}
	recAct := sanitizeSARIFText(cand.recommendedAct, 64)
	if recAct == "" {
		recAct = sarifActionForTier(recTier)
	}
	archetype := sanitizeSARIFText(cand.archetype, 64)
	if archetype == "" {
		archetype = engine.ArchetypeOpportunisticProbe
	}

	protoSet := make(map[string]bool, len(cand.protocols)+1)
	for _, p := range cand.protocols {
		if sp := sanitizeSARIFProto(p); sp != "" {
			protoSet[sp] = true
		}
	}
	if len(protoSet) == 0 && proto != "" {
		protoSet[proto] = true
	}
	protocols := sortedNonNilKeys(protoSet)

	mitreTechs := filterCanonicalSARIFMITRE(cand.mitreTechniques)
	taxa := buildSARIFResultTaxa(mitreTechs)

	locHash, findingHash := computeSARIFFingerprints(cand.rule.id, cid, wid, uri, tokID, startLine)
	fqn := "ouroboros/campaign/" + sanitizeSARIFIdentifierSegment(cid, "unattributed") + "/worker/" + sanitizeSARIFIdentifierSegment(wid, "unknown")

	msg := sanitizeSARIFText(cand.messageText, maxSARIFMessageBytes)
	if msg == "" {
		msg = fmt.Sprintf("%s detected in campaign %s at %s", cand.rule.name, cid, uri)
	}

	return SARIFResult{
		RuleID:    cand.rule.id,
		RuleIndex: cand.rule.index,
		Level:     cand.rule.level,
		Kind:      "fail",
		Message:   SARIFMessage{Text: msg},
		Locations: []SARIFLocation{
			{
				PhysicalLocation: SARIFPhysicalLocation{
					ArtifactLocation: SARIFArtifactLocation{URI: uri},
					Region:           SARIFRegion{StartLine: startLine},
				},
				LogicalLocations: []SARIFLogicalLocation{
					{
						Name:               cid,
						FullyQualifiedName: fqn,
						Kind:               "module",
					},
				},
			},
		},
		PartialFingerprints: map[string]string{
			"primaryLocationLineHash":        locHash,
			"ouroborosFindingFingerprint/v1": findingHash,
		},
		Taxa: taxa,
		Properties: SARIFResultProperties{
			CampaignID:        cid,
			WorkerID:          wid,
			SourceIP:          sourceIP,
			Protocol:          proto,
			Protocols:         protocols,
			KillChainPhase:    phase,
			RecommendedTier:   recTier,
			RecommendedAction: recAct,
			HoneyTokenID:      tokID,
			TokenChannel:      tokChan,
			MITRETechniques:   mitreTechs,
			AutonomyScore:     clampSARIFInt(cand.autonomyScore, 100),
			Archetype:         archetype,
			FrictionLevel:     clampSARIFInt(cand.frictionLevel, 3),
			EstADCR:           math.Round(sanitizeFiniteNonNegFloat(cand.estADCR)*100) / 100,
			SecuritySeverity:  cand.rule.securitySeverity,
			Timestamp:         formatSARIFTimeStr(cand.timestamp, genAt),
		},
	}
}

func buildCanonicalSARIFRules() []SARIFRule {
	out := make([]SARIFRule, len(canonicalSARIFRules))
	for i, r := range canonicalSARIFRules {
		out[i] = SARIFRule{
			ID:               r.id,
			Name:             r.name,
			ShortDescription: SARIFMessage{Text: r.shortDesc},
			FullDescription:  SARIFMessage{Text: r.fullDesc},
			Help: SARIFMultiformatMessage{
				Text:     r.helpText,
				Markdown: r.helpMarkdown,
			},
			HelpURI: sarifInformationURI,
			DefaultConfiguration: SARIFReportingConfiguration{
				Level: r.level,
			},
			Properties: SARIFRuleProperties{
				Tags:             slices.Clone(r.tags),
				Precision:        r.precision,
				ProblemSeverity:  r.problemSeverity,
				SecuritySeverity: r.securitySeverity,
			},
		}
	}
	return out
}

func buildCanonicalMITRETaxonomy() SARIFTaxonomy {
	taxa := make([]SARIFTaxon, len(graphMITRECatalog))
	for i, spec := range graphMITRECatalog {
		taxa[i] = SARIFTaxon{
			ID:               spec.id,
			Name:             spec.name,
			ShortDescription: SARIFMessage{Text: spec.tactic},
			HelpURI:          "https://attack.mitre.org/techniques/" + strings.ReplaceAll(spec.id, ".", "/") + "/",
		}
	}
	return SARIFTaxonomy{
		Name:             sarifTaxonomyName,
		Version:          sarifTaxonomyVersion,
		Organization:     sarifTaxonomyOrg,
		InformationURI:   sarifTaxonomyInfoURI,
		ShortDescription: SARIFMessage{Text: "MITRE ATT&CK Enterprise Matrix (14 frozen Ouroboros active-defense techniques)"},
		Taxa:             taxa,
	}
}

func buildSARIFResultTaxa(mitreIDs []string) []SARIFReportingDescriptorReference {
	if len(mitreIDs) == 0 {
		return []SARIFReportingDescriptorReference{}
	}
	out := make([]SARIFReportingDescriptorReference, 0, len(mitreIDs))
	for _, id := range mitreIDs {
		idx, ok := sarifMITREIndexByID[id]
		if !ok {
			continue
		}
		out = append(out, SARIFReportingDescriptorReference{
			ID:    id,
			Index: idx,
			ToolComponent: SARIFToolComponentReference{
				Name:  sarifTaxonomyName,
				Index: 0,
			},
		})
	}
	if len(out) == 0 {
		return []SARIFReportingDescriptorReference{}
	}
	return out
}

func filterCanonicalSARIFMITRE(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, id := range in {
		if _, ok := sarifMITREIndexByID[id]; !ok || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	if len(out) == 0 {
		return []string{}
	}
	slices.SortFunc(out, func(a, b string) int {
		return sarifMITREIndexByID[a] - sarifMITREIndexByID[b]
	})
	return out
}

func resolveLiveEventStartLine(cid string, ev engine.Event, proto string, idx int, tlStepByMatch map[string]int) int {
	if s, ok := tlStepByMatch[cid+"\x00"+ev.WorkerID+"\x00"+ev.HoneyTokenID+"\x00"+proto]; ok && s >= 1 {
		return s
	}
	if ev.Seq > 0 && ev.Seq <= 1_000_000_000 {
		return int(ev.Seq)
	}
	if s, ok := tlStepByMatch[cid+"\x00"+ev.WorkerID+"\x00"+proto]; ok && s >= 1 {
		return s
	}
	if idx >= 0 {
		return idx + 1
	}
	return 1
}

func synthesizeLiveSARIFMessage(rule sarifRuleSpec, cid, wid, proto, uri, tokID string, autonomyScore int, archetype string) string {
	var b strings.Builder
	b.WriteString(rule.shortDesc)
	b.WriteString(" (campaign=")
	b.WriteString(cid)
	b.WriteString(", worker=")
	b.WriteString(wid)
	b.WriteString(", protocol=")
	b.WriteString(proto)
	b.WriteString(", target=")
	b.WriteString(uri)
	if tokID != "" {
		b.WriteString(", token=")
		b.WriteString(tokID)
	}
	if rule.id == "OURO-003" {
		fmt.Fprintf(&b, ", autonomy_score=%d, archetype=%s", autonomyScore, archetype)
	}
	b.WriteByte(')')
	return sanitizeSARIFText(b.String(), maxSARIFMessageBytes)
}

func computeSARIFFingerprints(ruleID, campaignID, workerID, uri, honeyTokenID string, startLine int) (locHash, findingHash string) {
	lineStr := strconv.Itoa(max(1, startLine))
	h1 := sha256.Sum256([]byte("ouroboros-sarif-loc-v1\x00" + ruleID + "\x00" + uri + "\x00" + lineStr + "\x00" + campaignID))
	h2 := sha256.Sum256([]byte("ouroboros-sarif-finding-v1\x00" + ruleID + "\x00" + campaignID + "\x00" + workerID + "\x00" + uri + "\x00" + honeyTokenID + "\x00" + lineStr))
	return hex.EncodeToString(h1[:16]), hex.EncodeToString(h2[:16])
}

func compareSARIFResults(a, b SARIFResult) int {
	if cmp := sarifLevelRank(b.Level) - sarifLevelRank(a.Level); cmp != 0 {
		return cmp
	}
	if cmp := strings.Compare(a.Properties.CampaignID, b.Properties.CampaignID); cmp != 0 {
		return cmp
	}
	if cmp := strings.Compare(a.RuleID, b.RuleID); cmp != 0 {
		return cmp
	}
	return strings.Compare(a.PartialFingerprints["ouroborosFindingFingerprint/v1"], b.PartialFingerprints["ouroborosFindingFingerprint/v1"])
}

func sarifLevelRank(level string) int {
	switch level {
	case "error":
		return 3
	case "warning":
		return 2
	case "note":
		return 1
	default:
		return 0
	}
}

func sarifTierRank(tier string) int {
	switch strings.ToUpper(strings.TrimSpace(tier)) {
	case "L4":
		return 4
	case "L3":
		return 3
	case "L2":
		return 2
	case "L1":
		return 1
	default:
		return 0
	}
}

func sarifRuleConfidenceTier(rule string) string {
	switch strings.ToLower(strings.TrimSpace(rule)) {
	case "multi_worker_correlation", "deep_loop_engaged", "autonomous_ai_agent_detected":
		return "L4"
	case "stateful_chain_pivot", "honeytoken_redeemed":
		return "L3"
	case "exploit_probe_captured":
		return "L2"
	default:
		return "L1"
	}
}

func sarifActionForTier(tier string) string {
	switch strings.ToUpper(strings.TrimSpace(tier)) {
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

func buildSARIFArtifactURI(proto, rawPath, routeKind string) string {
	p := sanitizeSARIFProto(proto)

	cleaned := rawPath
	if idx := strings.IndexAny(cleaned, "?#"); idx >= 0 {
		cleaned = cleaned[:idx]
	}
	if schemeIdx := strings.Index(cleaned, "://"); schemeIdx >= 0 {
		cleaned = cleaned[schemeIdx+3:]
		if slashIdx := strings.IndexByte(cleaned, '/'); slashIdx >= 0 {
			cleaned = cleaned[slashIdx+1:]
		} else {
			cleaned = ""
		}
	}
	cleaned = strings.ReplaceAll(cleaned, "\\", "/")

	segs := make([]string, 0, maxSARIFURISegments)
	for _, rawSeg := range strings.Split(cleaned, "/") {
		seg := sanitizeSARIFURISegment(rawSeg)
		if seg == "" {
			continue
		}
		if len(segs) == 0 {
			low := strings.ToLower(seg)
			if low == p || (p == "mongodb" && low == "mongo") || (p == "postgres" && low == "pg") {
				continue
			}
		}
		segs = append(segs, seg)
		if len(segs) >= maxSARIFURISegments {
			break
		}
	}

	if len(segs) == 0 {
		if rkSeg := sanitizeSARIFURISegment(strings.ToLower(routeKind)); rkSeg != "" {
			segs = append(segs, rkSeg)
		}
	}

	var b strings.Builder
	b.Grow(len(p) + 32)
	b.WriteString("decoy/")
	b.WriteString(p)
	for _, seg := range segs {
		if b.Len()+1+len(seg) > maxSARIFURIBytes {
			break
		}
		b.WriteByte('/')
		b.WriteString(seg)
	}
	uri := b.String()
	if !isValidSARIFRelativeURI(uri) {
		return "decoy/" + p
	}
	return uri
}

func sanitizeSARIFProto(proto string) string {
	low := strings.ToLower(strings.TrimSpace(proto))
	var b strings.Builder
	b.Grow(len(low))
	for i := 0; i < len(low) && b.Len() < 32; i++ {
		c := low[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return "http"
	}
	return b.String()
}

func sanitizeSARIFURISegment(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	low := strings.ToLower(s)
	if strings.Contains(low, "%2e") || strings.Contains(low, "%2f") || strings.Contains(low, "%5c") || strings.Contains(low, "..") {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(s), maxSARIFSegmentBytes))
	for i := 0; i < len(s) && b.Len() < maxSARIFSegmentBytes; i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			b.WriteByte(c)
		}
	}
	seg := b.String()
	if seg == "" || seg == "." || seg == ".." || strings.Contains(seg, "..") {
		return ""
	}
	return seg
}

func sanitizeSARIFIdentifierSegment(raw, fallback string) string {
	s := strings.TrimSpace(raw)
	var b strings.Builder
	b.Grow(min(len(s), maxSARIFSegmentBytes))
	for i := 0; i < len(s) && b.Len() < maxSARIFSegmentBytes; i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == ':' {
			b.WriteByte(c)
		} else if c > 0x20 && c < 0x7f {
			b.WriteByte('_')
		}
	}
	out := b.String()
	if out == "" || out == "." || out == ".." || strings.Contains(out, "..") {
		return fallback
	}
	return out
}

func isValidSARIFRelativeURI(uri string) bool {
	if len(uri) == 0 || len(uri) > 512 {
		return false
	}
	if uri[0] == '/' || uri[0] == '\\' || uri[len(uri)-1] == '/' {
		return false
	}
	if strings.Contains(uri, "..") || strings.Contains(uri, "://") {
		return false
	}
	for i := 0; i < len(uri); i++ {
		c := uri[i]
		if c <= 0x20 || c >= 0x7f || c == '\\' || c == '?' || c == '#' || c == ':' || c == '%' {
			return false
		}
	}
	for _, seg := range strings.Split(uri, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.Contains(seg, "..") {
			return false
		}
	}
	return true
}

func sanitizeSARIFText(s string, maxBytes int) string {
	if s == "" || maxBytes <= 0 {
		return ""
	}
	s = strings.ToValidUTF8(s, "")
	var b strings.Builder
	b.Grow(min(len(s), maxBytes))
	prevSpace := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\r' || c == '\n' || c == '\t' {
			if !prevSpace && b.Len() > 0 {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		if c < 0x20 || c == 0x7f {
			continue
		}
		prevSpace = c == ' '
		b.WriteByte(c)
	}
	out := strings.TrimSpace(b.String())
	if len(out) <= maxBytes {
		return out
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(out[cut]) {
		cut--
	}
	return strings.TrimSpace(out[:cut])
}

type sarifSensitiveMarker struct {
	prefix string
	sep    byte
}

var sarifSensitiveMarkers = []sarifSensitiveMarker{
	{"sasl_password=", '='},
	{"sasl_password:", ':'},
	{"authorization:", ':'},
	{"access_token=", '='},
	{"access_token:", ':'},
	{"refresh_token=", '='},
	{"refresh_token:", ':'},
	{"password=", '='},
	{"password:", ':'},
	{"passwd=", '='},
	{"passwd:", ':'},
	{"secret=", '='},
	{"secret:", ':'},
	{"api_key=", '='},
	{"api_key:", ':'},
	{"apikey=", '='},
	{"apikey:", ':'},
	{"bearer ", ' '},
	{"basic ", ' '},
	{"pwd=", '='},
	{"pwd:", ':'},
	{"pass=", '='},
}

func redactSensitiveSARIFText(s string) string {
	if s == "" {
		return ""
	}
	var out strings.Builder
	i := 0
	changed := false
	for i < len(s) {
		matched := false
		if i == 0 || !isSARIFIdentByte(s[i-1]) {
			for _, m := range sarifSensitiveMarkers {
				if hasSARIFASCIIPrefixFold(s[i:], m.prefix) {
					if !changed {
						out.Grow(len(s) + 16)
						out.WriteString(s[:i])
						changed = true
					}
					valStart := i + len(m.prefix)
					if m.sep == ':' {
						for valStart < len(s) && (s[valStart] == ' ' || s[valStart] == '\t') {
							valStart++
						}
					}
					out.WriteString(s[i:valStart])
					valEnd := scanSARIFSecretEnd(s, valStart)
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

func isSARIFIdentByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func hasSARIFASCIIPrefixFold(s, lowerPrefix string) bool {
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

func scanSARIFSecretEnd(s string, start int) int {
	i := start
	for i < len(s) {
		c := s[i]
		if c <= 0x20 || c == ',' || c == ';' || c == ')' || c == ']' || c == '}' || c == '"' || c == '\'' {
			break
		}
		i++
	}
	return i
}

func clampSARIFTime(t time.Time) time.Time {
	if t.IsZero() {
		return time.Time{}
	}
	u := t.UTC()
	if y := u.Year(); y < 1970 || y > 9999 {
		return time.Time{}
	}
	return u
}

func formatSARIFTime(t time.Time, fallback string) string {
	if u := clampSARIFTime(t); !u.IsZero() {
		return u.Format(time.RFC3339)
	}
	if fallback != "" {
		return fallback
	}
	return sarifEpochZeroUTC
}

func formatSARIFTimeStr(raw, fallback string) string {
	for _, cand := range []string{raw, fallback} {
		s := strings.TrimSpace(cand)
		if s == "" {
			continue
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
			if t, err := time.Parse(layout, s); err == nil {
				if u := clampSARIFTime(t); !u.IsZero() {
					return u.Format(time.RFC3339)
				}
			}
		}
	}
	return sarifEpochZeroUTC
}

func clampSARIFInt(v, maxVal int) int {
	if v < 0 {
		return 0
	}
	if v > maxVal {
		return maxVal
	}
	return v
}

func sanitizeFiniteNonNegFloat(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return v
}
