package forensics

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// SARIFVersion identifies the OASIS SARIF specification version emitted by Ouroboros.
	SARIFVersion = "2.1.0"
	// SARIFSchemaURI is the canonical OASIS SARIF 2.1.0 JSON Schema URI.
	SARIFSchemaURI = "https://json.schemastore.org/sarif-2.1.0.json"
	// SARIFMediaType is the HTTP media type for OASIS SARIF 2.1.0 JSON documents.
	SARIFMediaType = "application/sarif+json; charset=utf-8"
	// SARIFProductVersion identifies the Ouroboros release version recorded in SARIF tool.driver.
	SARIFProductVersion = "v8.1.0"
	// SARIFSemanticVersion is the SemVer 2.0.0 tool version recorded in SARIF tool.driver.
	SARIFSemanticVersion = "8.1.0"
	// SARIFSchemaVersion identifies the Ouroboros SARIF run property bag schema.
	SARIFSchemaVersion = "ouroboros-sarif-v1"
	// MaxSARIFResults caps the maximum number of SARIF results emitted per run.
	MaxSARIFResults = 1024

	sarifToolName         = "Ouroboros"
	sarifToolFullName     = "Ouroboros Active-Defense Honeypot & Autonomous AI Threat Observatory"
	sarifInformationURI   = "https://github.com/chuali-zi/Ouroboros"
	sarifTaxonomyName     = "MITRE ATT&CK"
	sarifTaxonomyVersion  = "15.1"
	sarifTaxonomyOrg      = "MITRE"
	sarifTaxonomyInfoURI  = "https://attack.mitre.org/"
	sarifSourceOffline    = "forensics_offline"
	sarifSourceLive       = "console_live"
	maxSARIFValidateBytes = 32 << 20
	maxSARIFMessageBytes  = 512
	maxSARIFURISegments   = 8
	maxSARIFSegmentBytes  = 64
	maxSARIFURIBytes      = 256
	maxSARIFCadenceDelta  = 86400000.0
	sarifAutonomousThresh = 60
)

// ErrSARIFInvalid is returned by ValidateSARIF when a SARIF 2.1.0 document fails
// JSON syntax, schema, rule/taxonomy cross-reference, URI safety, or non-null array checks.
var ErrSARIFInvalid = errors.New("forensics: invalid SARIF 2.1.0 document")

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

var mitreIndexByID = func() map[string]int {
	m := make(map[string]int, len(mitreCatalog))
	for i, spec := range mitreCatalog {
		m[spec.id] = i
	}
	return m
}()

type offlineAgentAssessment struct {
	autonomyScore     int
	threatScore       int
	autonomous        bool
	archetype         string
	frictionLevel     int
	recommendedTier   string
	recommendedAction string
	protocols         []string
	mitreTechniques   []string
	estADCR           float64
	workerCount       int
	maxDepth          int
}

type sarifFindingCandidate struct {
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

// BuildSARIF constructs a 100% deterministic, OASIS SARIF 2.1.0 compliant SARIFLog
// from an offline forensic Report and TimelineReport without mutating its inputs.
// All JSON array fields are initialized as non-nil slices so they serialize as [].
func BuildSARIF(rep Report, tl TimelineReport) SARIFLog {
	norm := normalizeReport(&rep)
	if len(tl.Events) == 0 && len(norm.Campaigns) > 0 {
		tl = BuildTimeline(&norm)
	}

	genAt := normalizeSARIFTimestamp(norm.GeneratedAt, epochZeroRFC3339)
	startUTC := normalizeSARIFTimestamp(norm.Summary.FirstSeen, genAt)
	endUTC := normalizeSARIFTimestamp(norm.Summary.LastSeen, genAt)
	if st, err1 := time.Parse(time.RFC3339Nano, startUTC); err1 == nil {
		if et, err2 := time.Parse(time.RFC3339Nano, endUTC); err2 == nil && et.Before(st) {
			endUTC = startUTC
		}
	}

	campaignFilter := sanitizeSARIFText(tl.Meta.CampaignFilter, 160)

	// Index timeline events and token channels by campaign for enrichment.
	tlEventsByCamp := make(map[string][]KillChainEvent, len(norm.Campaigns))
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
	for _, ev := range tl.Events {
		cid := ev.CampaignID
		if cid == "" {
			cid = "unattributed"
		}
		tlEventsByCamp[cid] = append(tlEventsByCamp[cid], ev)
		if ev.TokenID != "" && ev.TokenChannel != "" {
			k := cid + "\x00" + ev.TokenID
			if _, ok := tokenChanByKey[k]; !ok {
				tokenChanByKey[k] = ev.TokenChannel
			}
		}
	}

	candidates := make([]sarifFindingCandidate, 0, len(norm.Campaigns)*4)
	autonomousCount := 0

	for _, camp := range norm.Campaigns {
		cid := camp.CampaignID
		if cid == "" {
			cid = "unattributed"
		}
		campTLEvents := tlEventsByCamp[cid]
		assess := assessOfflineAgentProfile(camp, campTLEvents)
		if assess.autonomous {
			autonomousCount++
		}
		campFindings := extractCampaignSARIFFindings(camp, campTLEvents, assess, tokenChanByKey, tokenOriginByKey, genAt)
		candidates = append(candidates, campFindings...)
	}

	// Timeline-only fallback when Report.Campaigns is empty but TimelineReport has events.
	if len(norm.Campaigns) == 0 && len(tl.Events) > 0 {
		candidates = append(candidates, extractTimelineOnlySARIFFindings(tl, tokenChanByKey, genAt)...)
	}

	// Convert candidates into SARIFResult values with deduplication by canonical fingerprint.
	byFingerprint := make(map[string]SARIFResult, len(candidates))
	results := make([]SARIFResult, 0, len(candidates))
	for _, cand := range candidates {
		res := buildSARIFResult(cand, genAt)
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

	// Count distinct canonical MITRE techniques referenced in emitted results.
	coveredMITRE := make(map[string]bool, len(mitreCatalog))
	for _, res := range results {
		for _, tx := range res.Taxa {
			if _, ok := mitreIndexByID[tx.ID]; ok {
				coveredMITRE[tx.ID] = true
			}
		}
	}

	campaignsTotal := len(norm.Campaigns)
	if campaignsTotal == 0 && len(tl.Campaigns) > 0 {
		campaignsTotal = len(tl.Campaigns)
	}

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
					Source:                   sarifSourceOffline,
					CampaignFilter:           campaignFilter,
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
			Source:         sarifSourceOffline,
			CampaignFilter: campaignFilter,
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

// RenderSARIF builds an OASIS SARIF 2.1.0 document from rep and tl and encodes it
// as deterministic, 2-space indented JSON with SetEscapeHTML(false) and a trailing LF.
func RenderSARIF(rep Report, tl TimelineReport) ([]byte, error) {
	doc := BuildSARIF(rep, tl)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, fmt.Errorf("forensics: encode SARIF 2.1.0: %w", err)
	}
	return buf.Bytes(), nil
}

// ValidateSARIF strictly validates an OASIS SARIF 2.1.0 JSON document emitted by
// Ouroboros (offline forensics or live console). It enforces valid JSON without
// trailing data, exact schema/version, 8 ordered OURO-001..OURO-008 rules,
// 14 frozen MITRE ATT&CK taxonomy entries, non-null JSON arrays, safe relative
// artifactLocation URIs, startLine >= 1, partialFingerprints, and result bounds.
func ValidateSARIF(raw []byte) error {
	if len(raw) == 0 {
		return fmt.Errorf("%w: empty payload", ErrSARIFInvalid)
	}
	if len(raw) > maxSARIFValidateBytes {
		return fmt.Errorf("%w: payload size %d exceeds %d bytes", ErrSARIFInvalid, len(raw), maxSARIFValidateBytes)
	}

	// Ensure strict single JSON document with no trailing garbage and no null array fields.
	var generic any
	decRaw := json.NewDecoder(bytes.NewReader(raw))
	if err := decRaw.Decode(&generic); err != nil {
		return fmt.Errorf("%w: malformed JSON: %w", ErrSARIFInvalid, err)
	}
	var trailing any
	if err := decRaw.Decode(&trailing); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: trailing data after JSON object", ErrSARIFInvalid)
	}
	rootObj, ok := generic.(map[string]any)
	if !ok {
		return fmt.Errorf("%w: root must be a JSON object", ErrSARIFInvalid)
	}
	if err := rejectNullSARIFArrays(rootObj); err != nil {
		return err
	}

	var doc SARIFLog
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("%w: decode SARIFLog: %w", ErrSARIFInvalid, err)
	}

	if doc.Schema != SARIFSchemaURI {
		return fmt.Errorf("%w: unexpected $schema %q, want %q", ErrSARIFInvalid, doc.Schema, SARIFSchemaURI)
	}
	if doc.Version != SARIFVersion {
		return fmt.Errorf("%w: unexpected version %q, want %q", ErrSARIFInvalid, doc.Version, SARIFVersion)
	}
	if doc.Runs == nil || len(doc.Runs) == 0 {
		return fmt.Errorf("%w: runs must be a non-empty array", ErrSARIFInvalid)
	}

	for runIdx, run := range doc.Runs {
		if err := validateSARIFRun(runIdx, run); err != nil {
			return err
		}
	}

	return nil
}

func rejectNullSARIFArrays(v any) error {
	switch node := v.(type) {
	case map[string]any:
		for k, val := range node {
			if val == nil {
				switch k {
				case "runs", "rules", "taxonomies", "taxa", "invocations", "results",
					"locations", "logicalLocations", "protocols", "mitreTechniques", "tags":
					return fmt.Errorf("%w: array field %q must not be null", ErrSARIFInvalid, k)
				}
				continue
			}
			if err := rejectNullSARIFArrays(val); err != nil {
				return err
			}
		}
	case []any:
		for _, elem := range node {
			if err := rejectNullSARIFArrays(elem); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateSARIFRun(runIdx int, run SARIFRun) error {
	drv := run.Tool.Driver
	if drv.Name != sarifToolName {
		return fmt.Errorf("%w: runs[%d].tool.driver.name=%q, want %q", ErrSARIFInvalid, runIdx, drv.Name, sarifToolName)
	}
	if strings.TrimSpace(drv.Version) == "" || strings.TrimSpace(drv.SemanticVersion) == "" {
		return fmt.Errorf("%w: runs[%d].tool.driver missing version or semanticVersion", ErrSARIFInvalid, runIdx)
	}
	if drv.Rules == nil || len(drv.Rules) != len(canonicalSARIFRules) {
		return fmt.Errorf("%w: runs[%d].tool.driver.rules len=%d, want %d", ErrSARIFInvalid, runIdx, len(drv.Rules), len(canonicalSARIFRules))
	}
	for i, want := range canonicalSARIFRules {
		got := drv.Rules[i]
		if got.ID != want.id {
			return fmt.Errorf("%w: runs[%d].tool.driver.rules[%d].id=%q, want %q", ErrSARIFInvalid, runIdx, i, got.ID, want.id)
		}
		if got.Name != want.name {
			return fmt.Errorf("%w: runs[%d].tool.driver.rules[%d].name=%q, want %q", ErrSARIFInvalid, runIdx, i, got.Name, want.name)
		}
		if strings.TrimSpace(got.ShortDescription.Text) == "" {
			return fmt.Errorf("%w: runs[%d].tool.driver.rules[%d] empty shortDescription", ErrSARIFInvalid, runIdx, i)
		}
		if got.DefaultConfiguration.Level != want.level {
			return fmt.Errorf("%w: runs[%d].tool.driver.rules[%d].level=%q, want %q", ErrSARIFInvalid, runIdx, i, got.DefaultConfiguration.Level, want.level)
		}
		if !isValidSecuritySeverity(got.Properties.SecuritySeverity) {
			return fmt.Errorf("%w: runs[%d].tool.driver.rules[%d] invalid security-severity %q", ErrSARIFInvalid, runIdx, i, got.Properties.SecuritySeverity)
		}
		if strings.TrimSpace(got.Properties.Precision) == "" {
			return fmt.Errorf("%w: runs[%d].tool.driver.rules[%d] missing precision", ErrSARIFInvalid, runIdx, i)
		}
	}

	if run.Taxonomies == nil || len(run.Taxonomies) == 0 {
		return fmt.Errorf("%w: runs[%d].taxonomies must be non-empty", ErrSARIFInvalid, runIdx)
	}
	tax := run.Taxonomies[0]
	if tax.Name != sarifTaxonomyName || tax.Version != sarifTaxonomyVersion || tax.Organization != sarifTaxonomyOrg {
		return fmt.Errorf("%w: runs[%d].taxonomies[0] metadata mismatch (%q/%q/%q)", ErrSARIFInvalid, runIdx, tax.Name, tax.Version, tax.Organization)
	}
	if tax.Taxa == nil || len(tax.Taxa) != len(mitreCatalog) {
		return fmt.Errorf("%w: runs[%d].taxonomies[0].taxa len=%d, want %d", ErrSARIFInvalid, runIdx, len(tax.Taxa), len(mitreCatalog))
	}
	for i, want := range mitreCatalog {
		got := tax.Taxa[i]
		if got.ID != want.id {
			return fmt.Errorf("%w: runs[%d].taxonomies[0].taxa[%d].id=%q, want %q", ErrSARIFInvalid, runIdx, i, got.ID, want.id)
		}
		if strings.TrimSpace(got.Name) == "" || strings.TrimSpace(got.ShortDescription.Text) == "" {
			return fmt.Errorf("%w: runs[%d].taxonomies[0].taxa[%d] missing name or tactic", ErrSARIFInvalid, runIdx, i)
		}
	}

	if run.Invocations == nil || len(run.Invocations) == 0 {
		return fmt.Errorf("%w: runs[%d].invocations must be non-empty", ErrSARIFInvalid, runIdx)
	}
	inv := run.Invocations[0]
	if !inv.ExecutionSuccessful {
		return fmt.Errorf("%w: runs[%d].invocations[0].executionSuccessful must be true", ErrSARIFInvalid, runIdx)
	}
	if !isValidUTCTimestamp(inv.StartTimeUTC) || !isValidUTCTimestamp(inv.EndTimeUTC) {
		return fmt.Errorf("%w: runs[%d].invocations[0] invalid UTC timestamps (%q, %q)", ErrSARIFInvalid, runIdx, inv.StartTimeUTC, inv.EndTimeUTC)
	}
	if inv.Properties.Source != sarifSourceOffline && inv.Properties.Source != sarifSourceLive {
		return fmt.Errorf("%w: runs[%d].invocations[0].properties.source=%q invalid", ErrSARIFInvalid, runIdx, inv.Properties.Source)
	}
	if inv.Properties.CampaignsTotal < 0 || inv.Properties.AutonomousAgentsDetected < 0 ||
		inv.Properties.MITRETechniquesCovered < 0 || inv.Properties.MITRETechniquesCovered > len(mitreCatalog) {
		return fmt.Errorf("%w: runs[%d].invocations[0].properties counters out of range", ErrSARIFInvalid, runIdx)
	}

	if run.Results == nil {
		return fmt.Errorf("%w: runs[%d].results must not be null", ErrSARIFInvalid, runIdx)
	}
	if len(run.Results) > MaxSARIFResults {
		return fmt.Errorf("%w: runs[%d].results len=%d exceeds MaxSARIFResults=%d", ErrSARIFInvalid, runIdx, len(run.Results), MaxSARIFResults)
	}
	if inv.Properties.ResultsTotal != len(run.Results) {
		return fmt.Errorf("%w: runs[%d].invocations[0].properties.resultsTotal=%d != len(results)=%d", ErrSARIFInvalid, runIdx, inv.Properties.ResultsTotal, len(run.Results))
	}

	if run.Properties.SchemaVersion != SARIFSchemaVersion {
		return fmt.Errorf("%w: runs[%d].properties.schemaVersion=%q, want %q", ErrSARIFInvalid, runIdx, run.Properties.SchemaVersion, SARIFSchemaVersion)
	}
	if !isValidUTCTimestamp(run.Properties.GeneratedAt) {
		return fmt.Errorf("%w: runs[%d].properties.generatedAt=%q invalid UTC timestamp", ErrSARIFInvalid, runIdx, run.Properties.GeneratedAt)
	}
	if run.Properties.Source != inv.Properties.Source {
		return fmt.Errorf("%w: runs[%d].properties.source=%q mismatches invocation source %q", ErrSARIFInvalid, runIdx, run.Properties.Source, inv.Properties.Source)
	}
	if run.Properties.CampaignsTotal < 0 || run.Properties.ResultsTotal != len(run.Results) {
		return fmt.Errorf("%w: runs[%d].properties counts mismatch (campaigns=%d results=%d len=%d)", ErrSARIFInvalid, runIdx, run.Properties.CampaignsTotal, run.Properties.ResultsTotal, len(run.Results))
	}

	for i, res := range run.Results {
		if err := validateSARIFResult(runIdx, i, res, drv.Rules, tax.Taxa); err != nil {
			return err
		}
	}

	return nil
}

func validateSARIFResult(runIdx, idx int, res SARIFResult, rules []SARIFRule, taxa []SARIFTaxon) error {
	if res.RuleIndex < 0 || res.RuleIndex >= len(rules) {
		return fmt.Errorf("%w: runs[%d].results[%d].ruleIndex=%d out of bounds", ErrSARIFInvalid, runIdx, idx, res.RuleIndex)
	}
	if res.RuleID != rules[res.RuleIndex].ID {
		return fmt.Errorf("%w: runs[%d].results[%d].ruleId=%q mismatches rules[%d].id=%q", ErrSARIFInvalid, runIdx, idx, res.RuleID, res.RuleIndex, rules[res.RuleIndex].ID)
	}
	switch res.Level {
	case "error", "warning", "note":
	default:
		return fmt.Errorf("%w: runs[%d].results[%d].level=%q invalid", ErrSARIFInvalid, runIdx, idx, res.Level)
	}
	if res.Kind != "fail" {
		return fmt.Errorf("%w: runs[%d].results[%d].kind=%q, want \"fail\"", ErrSARIFInvalid, runIdx, idx, res.Kind)
	}
	if strings.TrimSpace(res.Message.Text) == "" || hasASCIIControlBytes(res.Message.Text) {
		return fmt.Errorf("%w: runs[%d].results[%d].message.text empty or contains control bytes", ErrSARIFInvalid, runIdx, idx)
	}
	if res.Locations == nil || len(res.Locations) == 0 {
		return fmt.Errorf("%w: runs[%d].results[%d].locations must be non-empty", ErrSARIFInvalid, runIdx, idx)
	}
	for li, loc := range res.Locations {
		if !isValidSARIFRelativeURI(loc.PhysicalLocation.ArtifactLocation.URI) {
			return fmt.Errorf("%w: runs[%d].results[%d].locations[%d] invalid relative URI %q", ErrSARIFInvalid, runIdx, idx, li, loc.PhysicalLocation.ArtifactLocation.URI)
		}
		if loc.PhysicalLocation.Region.StartLine < 1 {
			return fmt.Errorf("%w: runs[%d].results[%d].locations[%d].region.startLine=%d, want >= 1", ErrSARIFInvalid, runIdx, idx, li, loc.PhysicalLocation.Region.StartLine)
		}
		if loc.LogicalLocations == nil || len(loc.LogicalLocations) == 0 {
			return fmt.Errorf("%w: runs[%d].results[%d].locations[%d].logicalLocations must be non-empty", ErrSARIFInvalid, runIdx, idx, li)
		}
		for lli, ll := range loc.LogicalLocations {
			if strings.TrimSpace(ll.Name) == "" || strings.TrimSpace(ll.FullyQualifiedName) == "" || strings.TrimSpace(ll.Kind) == "" {
				return fmt.Errorf("%w: runs[%d].results[%d].locations[%d].logicalLocations[%d] incomplete", ErrSARIFInvalid, runIdx, idx, li, lli)
			}
			if hasASCIIControlBytes(ll.Name) || hasASCIIControlBytes(ll.FullyQualifiedName) {
				return fmt.Errorf("%w: runs[%d].results[%d].locations[%d].logicalLocations[%d] contains control bytes", ErrSARIFInvalid, runIdx, idx, li, lli)
			}
		}
	}

	if res.PartialFingerprints == nil {
		return fmt.Errorf("%w: runs[%d].results[%d].partialFingerprints missing", ErrSARIFInvalid, runIdx, idx)
	}
	for _, key := range []string{"primaryLocationLineHash", "ouroborosFindingFingerprint/v1"} {
		fp := res.PartialFingerprints[key]
		if len(fp) < 16 || len(fp) > 64 || !isHexLower(fp) {
			return fmt.Errorf("%w: runs[%d].results[%d].partialFingerprints[%q]=%q invalid hex", ErrSARIFInvalid, runIdx, idx, key, fp)
		}
	}

	if res.Taxa == nil {
		return fmt.Errorf("%w: runs[%d].results[%d].taxa must not be null", ErrSARIFInvalid, runIdx, idx)
	}
	for ti, tx := range res.Taxa {
		if tx.Index < 0 || tx.Index >= len(taxa) {
			return fmt.Errorf("%w: runs[%d].results[%d].taxa[%d].index=%d out of range", ErrSARIFInvalid, runIdx, idx, ti, tx.Index)
		}
		if tx.ID != taxa[tx.Index].ID {
			return fmt.Errorf("%w: runs[%d].results[%d].taxa[%d].id=%q mismatches taxonomy[%d]=%q", ErrSARIFInvalid, runIdx, idx, ti, tx.ID, tx.Index, taxa[tx.Index].ID)
		}
		if tx.ToolComponent.Index != 0 || (tx.ToolComponent.Name != "" && tx.ToolComponent.Name != sarifTaxonomyName) {
			return fmt.Errorf("%w: runs[%d].results[%d].taxa[%d].toolComponent invalid", ErrSARIFInvalid, runIdx, idx, ti)
		}
	}

	p := res.Properties
	if p.Protocols == nil {
		return fmt.Errorf("%w: runs[%d].results[%d].properties.protocols must not be null", ErrSARIFInvalid, runIdx, idx)
	}
	if p.MITRETechniques == nil {
		return fmt.Errorf("%w: runs[%d].results[%d].properties.mitreTechniques must not be null", ErrSARIFInvalid, runIdx, idx)
	}
	if p.AutonomyScore < 0 || p.AutonomyScore > 100 {
		return fmt.Errorf("%w: runs[%d].results[%d].properties.autonomyScore=%d out of [0,100]", ErrSARIFInvalid, runIdx, idx, p.AutonomyScore)
	}
	if p.FrictionLevel < 0 || p.FrictionLevel > 3 {
		return fmt.Errorf("%w: runs[%d].results[%d].properties.frictionLevel=%d out of [0,3]", ErrSARIFInvalid, runIdx, idx, p.FrictionLevel)
	}
	if math.IsNaN(p.EstADCR) || math.IsInf(p.EstADCR, 0) || p.EstADCR < 0 {
		return fmt.Errorf("%w: runs[%d].results[%d].properties.estAdcr=%v invalid", ErrSARIFInvalid, runIdx, idx, p.EstADCR)
	}
	if !isValidSecuritySeverity(p.SecuritySeverity) {
		return fmt.Errorf("%w: runs[%d].results[%d].properties.security-severity=%q invalid", ErrSARIFInvalid, runIdx, idx, p.SecuritySeverity)
	}
	if p.Timestamp != "" && !isValidUTCTimestamp(p.Timestamp) {
		return fmt.Errorf("%w: runs[%d].results[%d].properties.timestamp=%q invalid UTC timestamp", ErrSARIFInvalid, runIdx, idx, p.Timestamp)
	}

	return nil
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
	taxa := make([]SARIFTaxon, len(mitreCatalog))
	for i, spec := range mitreCatalog {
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

// assessOfflineAgentProfile computes the deterministic 5-dimension autonomy score,
// threat score, archetype, and adaptive friction level for an offline CampaignReport
// using the same scoring weights as live engine.ClassifyAgentProfiles.
func assessOfflineAgentProfile(camp CampaignReport, tlEvents []KillChainEvent) offlineAgentAssessment {
	protoSet := make(map[string]bool, len(camp.Protocols)+2)
	hasCloud := false
	hasWire := false

	addProto := func(p string) {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			return
		}
		protoSet[p] = true
		switch p {
		case "vault", "consul", "etcd", "container_api", "registry", "s3":
			hasCloud = true
		case "ssh", "redis", "postgres", "mysql", "ldap", "memcached", "amqp", "grpc", "mqtt", "socks5", "mongodb", "kafka", "nats", "modbus", "dns", "smtp", "websocket", "search":
			hasWire = true
		}
	}

	for _, p := range camp.Protocols {
		addProto(p)
	}
	for _, p := range camp.ProtocolChain {
		addProto(p)
	}

	workerSet := make(map[string]bool, len(camp.Workers)+2)
	for _, w := range camp.Workers {
		if w.WorkerID != "" {
			workerSet[w.WorkerID] = true
		}
		for _, p := range w.Protocols {
			addProto(p)
		}
	}

	mitreSet := make(map[string]bool, len(camp.MITRETechniques)+2)
	for _, id := range camp.MITRETechniques {
		if _, ok := mitreIndexByID[id]; ok {
			mitreSet[id] = true
		}
	}

	hasDeepLoopSig := slices.Contains(camp.Signals, "deep_loop_engaged")
	pivotCount := 0
	if slices.Contains(camp.Signals, "stateful_chain_pivot") {
		pivotCount = 1
	}
	probes := 0
	if slices.Contains(camp.Signals, "exploit_probe_captured") {
		probes = 1
	}

	maxDepth := max(0, camp.MaxDepth)
	timestamps := make([]time.Time, 0, len(camp.Timeline)+len(tlEvents))

	for _, te := range camp.Timeline {
		if te.Protocol != "" {
			addProto(te.Protocol)
		}
		if te.WorkerID != "" {
			workerSet[te.WorkerID] = true
		}
		if te.Depth > maxDepth {
			maxDepth = te.Depth
		}
		for _, id := range te.Techniques {
			if _, ok := mitreIndexByID[id]; ok {
				mitreSet[id] = true
			}
		}
		rk := strings.ToLower(strings.TrimSpace(te.RouteKind))
		lp := stripQueryLower(te.Path)
		if isOfflineCloudSurface(rk, lp) {
			hasCloud = true
		}
		if te.Kind != "signal" {
			if at := parseTimelineTime(te.At); !at.IsZero() && len(timestamps) < 2048 {
				timestamps = append(timestamps, at)
			}
			if isProbeEvent(normalizedRecord{routeKind: te.RouteKind, tokenAction: strings.ToLower(te.TokenAction)}) {
				probes++
			}
		} else {
			switch strings.ToLower(strings.TrimSpace(te.Rule)) {
			case "deep_loop_engaged":
				hasDeepLoopSig = true
			case "stateful_chain_pivot":
				pivotCount++
			case "exploit_probe_captured":
				probes++
			}
		}
	}

	tlTimestamps := make([]time.Time, 0, len(tlEvents))
	for _, ev := range tlEvents {
		if ev.Protocol != "" {
			addProto(ev.Protocol)
		}
		if ev.WorkerID != "" {
			workerSet[ev.WorkerID] = true
		}
		if ev.Depth > maxDepth {
			maxDepth = ev.Depth
		}
		if ev.Action == "probe" {
			if probes == 0 {
				probes = 1
			}
		}
		for _, id := range ev.MITREIDs {
			if _, ok := mitreIndexByID[id]; ok {
				mitreSet[id] = true
			}
		}
		if at := parseTimelineTime(ev.Timestamp); !at.IsZero() && len(tlTimestamps) < 2048 {
			tlTimestamps = append(tlTimestamps, at)
		}
	}
	if len(timestamps) < 2 && len(tlTimestamps) >= 2 {
		timestamps = tlTimestamps
	}

	workerCount := len(workerSet)
	if len(camp.Workers) > workerCount {
		workerCount = len(camp.Workers)
	}
	correlations := max(0, camp.Correlations)
	if correlations == 0 && slices.Contains(camp.Signals, "multi_worker_correlation") {
		correlations = 1
	}
	tokensRedeemed := max(0, camp.TokensRedeemed)
	if tokensRedeemed == 0 && slices.Contains(camp.Signals, "honeytoken_redeemed") {
		tokensRedeemed = 1
	}
	requestCount := max(0, camp.EventCount)
	if len(tlEvents) > requestCount {
		requestCount = len(tlEvents)
	}

	protocols := nonNilStrings(sortedKeys(protoSet))
	mitreTechs := nonNilStrings(sortedKeys(mitreSet))

	hasMCP := protoSet["mcp"]
	hasAgentTrap := protoSet["agent_trap"]
	hasAIGateway := protoSet["ai_gateway"]
	hasGraphQL := protoSet["graphql"]
	hasAISurface := hasMCP || hasAgentTrap || hasAIGateway || hasGraphQL

	// Dimension 1: Multi-Worker Zero-Cookie Coordination (max 25).
	dim1 := 0
	if correlations >= 2 {
		dim1 += 18
	} else if correlations == 1 {
		dim1 += 12
	}
	if workerCount >= 3 {
		dim1 += 7
	} else if workerCount == 2 {
		dim1 += 4
	}
	if dim1 > 25 {
		dim1 = 25
	}

	// Dimension 2: Stateful Causal Planning & Deep Loop (max 25).
	dim2 := 0
	switch {
	case maxDepth >= 4:
		dim2 += 12
	case maxDepth >= 2:
		dim2 += 8
	case maxDepth == 1:
		dim2 += 4
	}
	if hasDeepLoopSig {
		dim2 += 8
	}
	if pivotCount >= 2 {
		dim2 += 5
	} else if pivotCount == 1 {
		dim2 += 3
	}
	if dim2 > 25 {
		dim2 = 25
	}

	// Dimension 3: AI / Agent Surface Affinity (max 20).
	dim3 := 0
	if hasMCP {
		dim3 += 8
	}
	if hasAgentTrap {
		dim3 += 7
	}
	if hasAIGateway {
		dim3 += 5
	}
	if hasGraphQL {
		dim3 += 4
	}
	if dim3 > 20 {
		dim3 = 20
	}

	// Dimension 4: Cross-Protocol Lateral Breadth & Credential Chaining (max 15).
	dim4 := 0
	if len(protocols) >= 4 {
		dim4 += 8
	} else if len(protocols) >= 2 {
		dim4 += 5
	}
	if tokensRedeemed >= 3 {
		dim4 += 7
	} else if tokensRedeemed >= 1 {
		dim4 += 4
	}
	if dim4 > 15 {
		dim4 = 15
	}

	// Dimension 5: Machine Cadence Analysis (max 15).
	deltaCount, meanMS, cv := computeOfflineCadence(timestamps)
	dim5 := 0
	if deltaCount >= 2 && meanMS <= 1000.0 {
		dim5 += 10
	}
	if deltaCount >= 2 && meanMS > 0 && cv <= 0.35 {
		dim5 += 5
	}
	if dim5 > 15 {
		dim5 = 15
	}

	autonomyScore := clampInt(dim1+dim2+dim3+dim4+dim5, 100)
	autonomous := autonomyScore >= sarifAutonomousThresh

	// ThreatScore (0..100) aligned with engine.classifyCampaignProfile.
	confTier := strings.ToUpper(strings.TrimSpace(camp.RecommendedTier))
	if tierRank(confTier) == 0 {
		confTier = "L1"
	}
	tierBase := 6
	switch confTier {
	case "L4":
		tierBase = 40
	case "L3":
		tierBase = 28
	case "L2":
		tierBase = 16
	}
	surfaceTerm := 0
	if hasCloud || hasWire {
		surfaceTerm = 5
	}
	threatScore := clampInt(tierBase+min(4, tokensRedeemed)*5+min(5, maxDepth)*3+min(5, probes)*2+min(5, len(protocols))*2+surfaceTerm, 100)

	// 5-Archetype deterministic priority classification.
	archetype := "opportunistic_probe"
	switch {
	case autonomyScore >= sarifAutonomousThresh &&
		((hasAISurface && (tokensRedeemed > 0 || correlations > 0 || maxDepth >= 2)) ||
			(workerCount >= 2 && correlations >= 1 && (maxDepth >= 2 || hasDeepLoopSig || pivotCount >= 1))):
		archetype = "autonomous_ai_swarm"
	case hasCloud && (tokensRedeemed > 0 || correlations > 0 || maxDepth >= 1 || probes >= 1 || len(protocols) >= 2):
		archetype = "cloud_lateral_mover"
	case hasWire:
		archetype = "data_exfil_wire_scanner"
	case probes >= 1 || requestCount >= 3 || len(protocols) >= 2 || hasAISurface || maxDepth >= 1 || tokensRedeemed >= 1 || (deltaCount >= 2 && meanMS <= 1000.0):
		archetype = "automated_scanner"
	}

	// FrictionLevel (0..3), RecommendedTier, and RecommendedAction aligned with engine.
	frictionLevel := 0
	recTier := confTier
	switch {
	case autonomyScore >= 75 || threatScore >= 80 || correlations > 0 || hasDeepLoopSig || maxDepth >= 4:
		frictionLevel = 3
		if tierRank("L4") > tierRank(recTier) {
			recTier = "L4"
		}
	case autonomyScore >= 60 || threatScore >= 60 || maxDepth >= 2 || tokensRedeemed >= 2:
		frictionLevel = 2
		if tierRank("L3") > tierRank(recTier) {
			recTier = "L3"
		}
	case autonomyScore >= 30 || threatScore >= 30 || maxDepth >= 1 || probes >= 2:
		frictionLevel = 1
		if tierRank("L2") > tierRank(recTier) {
			recTier = "L2"
		}
	}

	estADCR := sanitizeFiniteNonNegFloat(camp.EstADCR)
	estADCR = math.Round(estADCR*100) / 100

	return offlineAgentAssessment{
		autonomyScore:     autonomyScore,
		threatScore:       threatScore,
		autonomous:        autonomous,
		archetype:         archetype,
		frictionLevel:     frictionLevel,
		recommendedTier:   recTier,
		recommendedAction: actionForTier(recTier),
		protocols:         protocols,
		mitreTechniques:   mitreTechs,
		estADCR:           estADCR,
		workerCount:       workerCount,
		maxDepth:          maxDepth,
	}
}

func isOfflineCloudSurface(rk, lp string) bool {
	switch {
	case strings.HasPrefix(rk, "cloud_meta_"),
		strings.HasPrefix(rk, "k8s_"),
		strings.HasPrefix(rk, "vault_"),
		strings.HasPrefix(rk, "consul_"),
		strings.HasPrefix(rk, "etcd_"),
		strings.HasPrefix(rk, "container_api_"),
		strings.HasPrefix(rk, "registry_"),
		strings.HasPrefix(rk, "labyrinth_s3_"):
		return true
	case lp == "/latest/meta-data" || strings.HasPrefix(lp, "/latest/meta-data/") || lp == "/latest/api/token":
		return true
	case lp == "/api/v1/namespaces" || strings.HasPrefix(lp, "/api/v1/namespaces/") || lp == "/apis" || strings.HasPrefix(lp, "/apis/"):
		return true
	case lp == "/socks5/imds" || strings.HasPrefix(lp, "/socks5/imds/"):
		return true
	case lp == "/s3" || strings.HasPrefix(lp, "/s3/"):
		return true
	case isRegistryPath(lp):
		return true
	}
	return false
}

func computeOfflineCadence(timestamps []time.Time) (deltaCount int, meanMS, cv float64) {
	if len(timestamps) < 2 {
		return 0, 0, 0
	}
	sorted := slices.Clone(timestamps)
	slices.SortFunc(sorted, func(a, b time.Time) int {
		return a.Compare(b)
	})

	deltas := make([]float64, len(sorted)-1)
	var sum float64
	for i := 1; i < len(sorted); i++ {
		d := safeOfflineDeltaMS(sorted[i-1], sorted[i])
		deltas[i-1] = d
		sum += d
	}
	n := float64(len(deltas))
	mean := sanitizeFiniteNonNegFloat(sum / n)
	if mean > maxSARIFCadenceDelta {
		mean = maxSARIFCadenceDelta
	}

	var varSum float64
	for _, d := range deltas {
		diff := d - mean
		varSum += diff * diff
	}
	jitter := sanitizeFiniteNonNegFloat(math.Sqrt(sanitizeFiniteNonNegFloat(varSum / n)))
	var ratio float64
	if mean > 0 {
		ratio = sanitizeFiniteNonNegFloat(jitter / mean)
	}
	return len(deltas), mean, ratio
}

func safeOfflineDeltaMS(prev, curr time.Time) float64 {
	if !curr.After(prev) {
		return 0
	}
	pSec := prev.Unix()
	cSec := curr.Unix()
	if cSec < pSec {
		return 0
	}
	uSec := uint64(cSec) - uint64(pSec)
	if uSec >= 86400 {
		return maxSARIFCadenceDelta
	}
	ms := float64(uSec)*1000.0 + float64(curr.Nanosecond()-prev.Nanosecond())/1e6
	ms = sanitizeFiniteNonNegFloat(ms)
	if ms > maxSARIFCadenceDelta {
		return maxSARIFCadenceDelta
	}
	return ms
}

func extractCampaignSARIFFindings(
	camp CampaignReport,
	tlEvents []KillChainEvent,
	assess offlineAgentAssessment,
	tokenChanByKey map[string]string,
	tokenOriginByKey map[string]string,
	genAt string,
) []sarifFindingCandidate {
	cid := camp.CampaignID
	if cid == "" {
		cid = "unattributed"
	}

	// Build local event lookup for enriching signal records that lack path/protocol/route_kind.
	type eventAnchor struct {
		entry TimelineEntry
		step  int
	}
	eventsByTokenWorker := make(map[string]eventAnchor)
	eventsByToken := make(map[string]eventAnchor)
	eventsByWorker := make(map[string]eventAnchor)
	var latestEvent eventAnchor
	hasAnyEvent := false

	// Map (worker, token, protocol, action) -> step from TimelineReport when available.
	tlStepByMatch := make(map[string]int, len(tlEvents))
	for _, ev := range tlEvents {
		k1 := ev.WorkerID + "\x00" + ev.TokenID + "\x00" + ev.Protocol
		if _, exists := tlStepByMatch[k1]; !exists {
			tlStepByMatch[k1] = ev.Step
		}
		k2 := ev.WorkerID + "\x00" + ev.Protocol
		if _, exists := tlStepByMatch[k2]; !exists {
			tlStepByMatch[k2] = ev.Step
		}
	}

	for idx, te := range camp.Timeline {
		if te.Kind == "signal" {
			continue
		}
		step := resolveEntryStartLine(te, idx, tlStepByMatch)
		anchor := eventAnchor{entry: te, step: step}
		hasAnyEvent = true
		latestEvent = anchor
		if te.WorkerID != "" {
			eventsByWorker[te.WorkerID] = anchor
		}
		if te.HoneyTokenID != "" {
			if te.TokenAction == "issued" {
				k := cid + "\x00" + te.HoneyTokenID
				if _, exists := tokenOriginByKey[k]; !exists && te.WorkerID != "" {
					tokenOriginByKey[k] = te.WorkerID
				}
			}
			eventsByToken[te.HoneyTokenID] = anchor
			if te.WorkerID != "" {
				eventsByTokenWorker[te.HoneyTokenID+"\x00"+te.WorkerID] = anchor
			}
		}
	}

	// Default campaign fallback worker/IP/protocol/path/timestamp.
	defaultWorker := "unknown"
	defaultIP := ""
	defaultProto := "http"
	defaultPath := ""
	defaultRoute := ""
	defaultTS := normalizeSARIFTimestamp(camp.LastSeen, normalizeSARIFTimestamp(camp.FirstSeen, genAt))
	if hasAnyEvent {
		if latestEvent.entry.WorkerID != "" {
			defaultWorker = latestEvent.entry.WorkerID
		}
		if latestEvent.entry.IP != "" {
			defaultIP = latestEvent.entry.IP
		}
		if latestEvent.entry.Protocol != "" {
			defaultProto = latestEvent.entry.Protocol
		}
		defaultPath = latestEvent.entry.Path
		defaultRoute = latestEvent.entry.RouteKind
		if latestEvent.entry.At != "" {
			defaultTS = normalizeSARIFTimestamp(latestEvent.entry.At, defaultTS)
		}
	} else {
		if len(camp.Workers) > 0 {
			w := camp.Workers[len(camp.Workers)-1]
			if w.WorkerID != "" {
				defaultWorker = w.WorkerID
			}
			if len(w.IPs) > 0 {
				defaultIP = w.IPs[0]
			}
			if len(w.Protocols) > 0 {
				defaultProto = w.Protocols[len(w.Protocols)-1]
			}
		} else if len(assess.protocols) > 0 {
			defaultProto = assess.protocols[0]
		}
	}

	resolveTokChan := func(tokID, rk, rawPath, proto string) string {
		if tokID != "" {
			if ch := tokenChanByKey[cid+"\x00"+tokID]; ch != "" {
				return ch
			}
		}
		return inferChannelFromRecord(rk, rawPath, proto)
	}

	emittedRules := make(map[string]bool, 8)
	dedupKeys := make(map[string]bool, 16)
	var out []sarifFindingCandidate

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

		// Canonical dedup key collapses duplicate signal + parent event emissions cleanly.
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

		canonicalTechs := filterCanonicalMITRE(techs)
		if len(canonicalTechs) == 0 && rule.id == "OURO-003" {
			canonicalTechs = slices.Clone(assess.mitreTechniques)
		}
		if len(canonicalTechs) == 0 {
			switch rule.id {
			case "OURO-001", "OURO-005":
				canonicalTechs = []string{"T1078"}
			case "OURO-008":
				canonicalTechs = []string{"T1595"}
			}
		}

		phase, _ := resolveKillChainPhase(canonicalTechs, proto, rk, tokAction, rule.name)
		tokChan := ""
		if tokID != "" {
			tokChan = resolveTokChan(tokID, rk, rawPath, proto)
		}

		msg := sanitizeSARIFText(redactSensitiveText(summary), maxSARIFMessageBytes)
		if msg == "" {
			msg = synthesizeSARIFMessage(rule, cid, wid, proto, uri, tokID, assess)
		}

		out = append(out, sarifFindingCandidate{
			rule:            rule,
			campaignID:      cid,
			workerID:        wid,
			sourceIP:        ip,
			protocol:        proto,
			protocols:       slices.Clone(assess.protocols),
			rawPath:         rawPath,
			routeKind:       rk,
			startLine:       startLine,
			killChainPhase:  phase,
			recommendedTier: assess.recommendedTier,
			recommendedAct:  assess.recommendedAction,
			honeyTokenID:    tokID,
			tokenChannel:    tokChan,
			mitreTechniques: canonicalTechs,
			autonomyScore:   assess.autonomyScore,
			archetype:       assess.archetype,
			frictionLevel:   assess.frictionLevel,
			estADCR:         assess.estADCR,
			timestamp:       normalizeSARIFTimestamp(ts, defaultTS),
			messageText:     msg,
		})
	}

	// Pass A: Explicit signal records in camp.Timeline.
	for idx, te := range camp.Timeline {
		if te.Kind != "signal" {
			continue
		}
		rule, ok := sarifRuleBySignal[strings.ToLower(strings.TrimSpace(te.Rule))]
		if !ok {
			continue
		}
		proto := te.Protocol
		rawPath := te.Path
		rk := te.RouteKind
		ip := te.IP
		wid := te.WorkerID
		startLine := resolveEntryStartLine(te, idx, tlStepByMatch)
		techs := slices.Clone(te.Techniques)

		// Enrich sparse signal records from their parent/companion event in the same campaign.
		var anchor eventAnchor
		foundAnchor := false
		if te.HoneyTokenID != "" && wid != "" {
			if a, exists := eventsByTokenWorker[te.HoneyTokenID+"\x00"+wid]; exists {
				anchor, foundAnchor = a, true
			}
		}
		if !foundAnchor && te.HoneyTokenID != "" {
			if a, exists := eventsByToken[te.HoneyTokenID]; exists {
				anchor, foundAnchor = a, true
			}
		}
		if !foundAnchor && wid != "" {
			if a, exists := eventsByWorker[wid]; exists {
				anchor, foundAnchor = a, true
			}
		}
		if foundAnchor {
			if rawPath == "" {
				rawPath = anchor.entry.Path
			}
			if rk == "" {
				rk = anchor.entry.RouteKind
			}
			if proto == "" || (proto == "http" && anchor.entry.Protocol != "" && anchor.entry.Protocol != "http" && te.Path == "" && te.RouteKind == "") {
				proto = anchor.entry.Protocol
			}
			if ip == "" {
				ip = anchor.entry.IP
			}
			if len(techs) == 0 {
				techs = slices.Clone(anchor.entry.Techniques)
			}
			if te.Seq == 0 && anchor.step > 0 {
				startLine = anchor.step
			}
		}

		tokAct := te.TokenAction
		if tokAct == "" {
			switch rule.name {
			case "honeytoken_issued":
				tokAct = "issued"
			case "honeytoken_redeemed", "multi_worker_correlation":
				tokAct = "redeemed"
			}
		}
		addCandidate(rule, wid, ip, proto, rawPath, rk, startLine, te.HoneyTokenID, tokAct, te.At, te.Summary, techs)
	}

	// Pass B: Event records in camp.Timeline.
	for idx, te := range camp.Timeline {
		if te.Kind == "signal" {
			continue
		}
		startLine := resolveEntryStartLine(te, idx, tlStepByMatch)
		tokAct := strings.ToLower(strings.TrimSpace(te.TokenAction))
		rk := strings.ToLower(strings.TrimSpace(te.RouteKind))

		if tokAct == "redeemed" {
			if te.HoneyTokenID != "" {
				origin := tokenOriginByKey[cid+"\x00"+te.HoneyTokenID]
				if origin != "" && te.WorkerID != "" && origin != te.WorkerID {
					addCandidate(canonicalSARIFRules[0], te.WorkerID, te.IP, te.Protocol, te.Path, te.RouteKind, startLine, te.HoneyTokenID, "redeemed", te.At, te.Summary, te.Techniques)
				}
			}
			addCandidate(canonicalSARIFRules[4], te.WorkerID, te.IP, te.Protocol, te.Path, te.RouteKind, startLine, te.HoneyTokenID, "redeemed", te.At, te.Summary, te.Techniques)
		}
		if te.Depth >= 4 {
			addCandidate(canonicalSARIFRules[1], te.WorkerID, te.IP, te.Protocol, te.Path, te.RouteKind, startLine, te.HoneyTokenID, tokAct, te.At, te.Summary, te.Techniques)
		} else if te.Depth >= 2 && (tokAct == "redeemed" || len(assess.protocols) >= 2 || slices.Contains(camp.Signals, "stateful_chain_pivot")) {
			addCandidate(canonicalSARIFRules[3], te.WorkerID, te.IP, te.Protocol, te.Path, te.RouteKind, startLine, te.HoneyTokenID, tokAct, te.At, te.Summary, te.Techniques)
		}
		if isProbeEvent(normalizedRecord{routeKind: te.RouteKind, tokenAction: tokAct}) {
			addCandidate(canonicalSARIFRules[5], te.WorkerID, te.IP, te.Protocol, te.Path, te.RouteKind, startLine, te.HoneyTokenID, tokAct, te.At, te.Summary, te.Techniques)
		}
		if tokAct == "issued" {
			addCandidate(canonicalSARIFRules[6], te.WorkerID, te.IP, te.Protocol, te.Path, te.RouteKind, startLine, te.HoneyTokenID, "issued", te.At, te.Summary, te.Techniques)
		}
		if strings.HasPrefix(rk, "recon_") || strings.HasPrefix(rk, "agent_trap_") || rk == "labyrinth_git" || strings.HasPrefix(rk, "labyrinth_s3_") || slices.Contains(te.Techniques, "T1595") {
			addCandidate(canonicalSARIFRules[7], te.WorkerID, te.IP, te.Protocol, te.Path, te.RouteKind, startLine, te.HoneyTokenID, tokAct, te.At, te.Summary, te.Techniques)
		}
	}

	// Pass C: Campaign-level signals not yet materialized (e.g. event.signals without standalone signal lines or summary-only reports).
	defaultTok := ""
	if len(camp.HoneyTokens) > 0 {
		defaultTok = camp.HoneyTokens[0]
	}
	defaultStep := 1
	if hasAnyEvent && latestEvent.step >= 1 {
		defaultStep = latestEvent.step
	}
	for _, sigName := range camp.Signals {
		rule, ok := sarifRuleBySignal[strings.ToLower(strings.TrimSpace(sigName))]
		if !ok || emittedRules[rule.name] {
			continue
		}
		tokID := ""
		tokAct := ""
		switch rule.name {
		case "multi_worker_correlation", "honeytoken_redeemed":
			tokID = defaultTok
			tokAct = "redeemed"
		case "honeytoken_issued":
			tokID = defaultTok
			tokAct = "issued"
		}
		addCandidate(rule, defaultWorker, defaultIP, defaultProto, defaultPath, defaultRoute, defaultStep, tokID, tokAct, defaultTS, "", assess.mitreTechniques)
	}
	if camp.Correlations > 0 && !emittedRules["multi_worker_correlation"] {
		addCandidate(canonicalSARIFRules[0], defaultWorker, defaultIP, defaultProto, defaultPath, defaultRoute, defaultStep, defaultTok, "redeemed", defaultTS, "", assess.mitreTechniques)
	}
	if camp.MaxDepth >= 4 && !emittedRules["deep_loop_engaged"] {
		addCandidate(canonicalSARIFRules[1], defaultWorker, defaultIP, defaultProto, defaultPath, defaultRoute, max(defaultStep, camp.MaxDepth), defaultTok, "", defaultTS, "", assess.mitreTechniques)
	}

	// Pass D: OURO-003 Autonomous AI Agent detection (isomorphic offline autonomyScore >= 60).
	if assess.autonomous {
		bestProto := defaultProto
		for _, preferred := range []string{"mcp", "agent_trap", "ai_gateway", "kafka", "mongodb"} {
			if slices.Contains(assess.protocols, preferred) {
				bestProto = preferred
				break
			}
		}
		autoMsg := fmt.Sprintf("Autonomous AI agent detected in campaign %s (autonomy_score=%d/100, archetype=%s, workers=%d, protocols=%s, max_depth=%d)",
			cid, assess.autonomyScore, assess.archetype, assess.workerCount, strings.Join(assess.protocols, ","), assess.maxDepth)
		addCandidate(canonicalSARIFRules[2], defaultWorker, defaultIP, bestProto, defaultPath, defaultRoute, max(defaultStep, assess.maxDepth), defaultTok, "", defaultTS, autoMsg, assess.mitreTechniques)
	}

	return out
}

func extractTimelineOnlySARIFFindings(tl TimelineReport, tokenChanByKey map[string]string, genAt string) []sarifFindingCandidate {
	out := make([]sarifFindingCandidate, 0, len(tl.Events))
	for _, ev := range tl.Events {
		cid := ev.CampaignID
		if cid == "" {
			cid = "unattributed"
		}
		var rule sarifRuleSpec
		matched := false
		switch {
		case ev.CrossWorker && (ev.Action == "redeem" || ev.Action == "relay"):
			rule, matched = canonicalSARIFRules[0], true
		case ev.Depth >= 4:
			rule, matched = canonicalSARIFRules[1], true
		case ev.Action == "redeem" || ev.Action == "relay":
			rule, matched = canonicalSARIFRules[4], true
		case ev.Action == "probe" || ev.Action == "invalid":
			rule, matched = canonicalSARIFRules[5], true
		case ev.Action == "mint":
			rule, matched = canonicalSARIFRules[6], true
		case ev.Action == "recon":
			rule, matched = canonicalSARIFRules[7], true
		default:
			if r, ok := sarifRuleBySignal[strings.ToLower(strings.TrimSpace(ev.Action))]; ok {
				rule, matched = r, true
			}
		}
		if !matched {
			continue
		}
		proto := ev.Protocol
		if proto == "" {
			proto = "http"
		}
		wid := ev.WorkerID
		if wid == "" {
			wid = "unknown"
		}
		tier := ruleConfidenceTier(rule.name)
		techs := filterCanonicalMITRE(ev.MITREIDs)
		phase := ev.Phase
		if phase == "" {
			phase, _ = resolveKillChainPhase(techs, proto, ev.RouteKind, "", rule.name)
		}
		tokChan := ev.TokenChannel
		if tokChan == "" && ev.TokenID != "" {
			tokChan = tokenChanByKey[cid+"\x00"+ev.TokenID]
		}
		msg := sanitizeSARIFText(redactSensitiveText(ev.Summary), maxSARIFMessageBytes)
		if msg == "" {
			msg = fmt.Sprintf("%s observed on %s (%s)", rule.name, proto, cid)
		}
		out = append(out, sarifFindingCandidate{
			rule:            rule,
			campaignID:      cid,
			workerID:        wid,
			sourceIP:        ev.IP,
			protocol:        proto,
			protocols:       []string{proto},
			routeKind:       ev.RouteKind,
			startLine:       max(1, ev.Step),
			killChainPhase:  phase,
			recommendedTier: tier,
			recommendedAct:  actionForTier(tier),
			honeyTokenID:    ev.TokenID,
			tokenChannel:    tokChan,
			mitreTechniques: techs,
			autonomyScore:   0,
			archetype:       "opportunistic_probe",
			frictionLevel:   0,
			estADCR:         0,
			timestamp:       normalizeSARIFTimestamp(ev.Timestamp, genAt),
			messageText:     msg,
		})
	}
	return out
}

func buildSARIFResult(cand sarifFindingCandidate, genAt string) SARIFResult {
	cid := sanitizeSARIFText(cand.campaignID, maxFieldLen)
	if cid == "" {
		cid = "unattributed"
	}
	wid := sanitizeSARIFText(cand.workerID, maxFieldLen)
	if wid == "" {
		wid = "unknown"
	}
	proto := sanitizeSARIFProto(cand.protocol)
	uri := buildSARIFArtifactURI(proto, cand.rawPath, cand.routeKind)
	startLine := max(1, cand.startLine)
	tokID := sanitizeSARIFText(cand.honeyTokenID, maxFieldLen)
	tokChan := sanitizeSARIFText(cand.tokenChannel, 64)
	sourceIP := sanitizeSARIFText(cand.sourceIP, 64)
	phase := sanitizeSARIFText(cand.killChainPhase, 64)
	if phase == "" {
		phase = "reconnaissance"
	}
	recTier := strings.ToUpper(strings.TrimSpace(cand.recommendedTier))
	if tierRank(recTier) == 0 {
		recTier = ruleConfidenceTier(cand.rule.name)
	}
	recAct := sanitizeSARIFText(cand.recommendedAct, 64)
	if recAct == "" {
		recAct = actionForTier(recTier)
	}
	archetype := sanitizeSARIFText(cand.archetype, 64)
	if archetype == "" {
		archetype = "opportunistic_probe"
	}
	cleanedProtos := make([]string, 0, len(cand.protocols))
	for _, p := range cand.protocols {
		if sp := sanitizeSARIFProto(p); sp != "" {
			cleanedProtos = append(cleanedProtos, sp)
		}
	}
	protocols := nonNilStrings(dedupSortedStrings(cleanedProtos))
	if len(protocols) == 0 && proto != "" {
		protocols = []string{proto}
	}
	mitreTechs := filterCanonicalMITRE(cand.mitreTechniques)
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
			AutonomyScore:     clampInt(cand.autonomyScore, 100),
			Archetype:         archetype,
			FrictionLevel:     clampInt(cand.frictionLevel, 3),
			EstADCR:           math.Round(sanitizeFiniteNonNegFloat(cand.estADCR)*100) / 100,
			SecuritySeverity:  cand.rule.securitySeverity,
			Timestamp:         normalizeSARIFTimestamp(cand.timestamp, genAt),
		},
	}
}

func resolveEntryStartLine(te TimelineEntry, idx int, tlStepByMatch map[string]int) int {
	if s, ok := tlStepByMatch[te.WorkerID+"\x00"+te.HoneyTokenID+"\x00"+te.Protocol]; ok && s >= 1 {
		return s
	}
	if te.Seq > 0 && te.Seq <= 1_000_000_000 {
		return int(te.Seq)
	}
	if s, ok := tlStepByMatch[te.WorkerID+"\x00"+te.Protocol]; ok && s >= 1 {
		return s
	}
	if idx >= 0 {
		return idx + 1
	}
	return 1
}

func synthesizeSARIFMessage(rule sarifRuleSpec, cid, wid, proto, uri, tokID string, assess offlineAgentAssessment) string {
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
		fmt.Fprintf(&b, ", autonomy_score=%d, archetype=%s", assess.autonomyScore, assess.archetype)
	}
	b.WriteByte(')')
	return sanitizeSARIFText(b.String(), maxSARIFMessageBytes)
}

func buildSARIFResultTaxa(mitreIDs []string) []SARIFReportingDescriptorReference {
	if len(mitreIDs) == 0 {
		return []SARIFReportingDescriptorReference{}
	}
	out := make([]SARIFReportingDescriptorReference, 0, len(mitreIDs))
	for _, id := range mitreIDs {
		idx, ok := mitreIndexByID[id]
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

func filterCanonicalMITRE(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, id := range in {
		if _, ok := mitreIndexByID[id]; !ok || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	if len(out) == 0 {
		return []string{}
	}
	slices.SortFunc(out, func(a, b string) int {
		return mitreIndexByID[a] - mitreIndexByID[b]
	})
	return out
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

// buildSARIFArtifactURI constructs a canonical, traversal-free, control-char-free
// relative URI under "decoy/<proto>/..." such as "decoy/kafka/produce" or "decoy/http/.env".
func buildSARIFArtifactURI(proto, rawPath, routeKind string) string {
	p := sanitizeSARIFProto(proto)

	cleaned := rawPath
	if idx := strings.IndexAny(cleaned, "?#"); idx >= 0 {
		cleaned = cleaned[:idx]
	}
	// Strip URL schemes like "http://host/path" so schemes never leak into relative URIs.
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

func hasASCIIControlBytes(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

func normalizeSARIFTimestamp(raw, fallback string) string {
	for _, cand := range []string{raw, fallback} {
		s := strings.TrimSpace(cand)
		if s == "" {
			continue
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
			if t, err := time.Parse(layout, s); err == nil {
				u := clampTime(t)
				if !u.IsZero() {
					return u.UTC().Format(time.RFC3339)
				}
			}
		}
	}
	return epochZeroRFC3339
}

func isValidUTCTimestamp(s string) bool {
	if s == "" || !strings.HasSuffix(s, "Z") {
		return false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return false
	}
	y := t.UTC().Year()
	return y >= 1970 && y <= 9999
}

func isValidSecuritySeverity(s string) bool {
	if strings.TrimSpace(s) == "" || len(s) > 8 {
		return false
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return false
	}
	return v >= 0.0 && v <= 10.0
}

func sanitizeFiniteNonNegFloat(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return v
}
