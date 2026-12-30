// Package bridge implements the Ouroboros v2.0 pre-pentest-to-dynamic-defense
// compiler (UAFG v1.0 IR, anti-hallucination TruthGate, pure-Go Edmonds-Karp
// Min-Cut solver, multi-target defense artifact emitter, semantic plan diff,
// and closed-loop telemetry feedback processor). It uses Go 1.22 stdlib only
// and performs zero command execution.
package bridge

import "strings"

const (
	// UAFGSchemaVersion identifies the Unified Attack-Defense Flow Graph IR version.
	UAFGSchemaVersion = "uafg-v1.0"

	// Triage action classes produced by TG-06.
	ActionVirtualPatch     = "virtual_patch"
	ActionShadowDivert     = "shadow_divert"
	ActionChokePointCut    = "choke_point_cut"
	ActionCodeFixMandatory = "code_fix_mandatory"

	// Dispositions assigned by RunTruthGate or governance auto-retire.
	DispositionAccepted    = "accepted"
	DispositionQuarantined = "quarantined"
	DispositionDowngraded  = "downgraded"
	DispositionRetired     = "retired"

	// SuperSource and SuperSink are the canonical flow network terminals for Min-Cut.
	SuperSource = "entry:internet"
	SuperSink   = "sink:crown_jewels"
)

// Document is the compiled UAFG v1.0 intermediate representation.
type Document struct {
	SchemaVersion string             `json:"schema_version"`
	RunID         string             `json:"run_id"`
	SourceEngine  string             `json:"source_engine"`
	Title         string             `json:"title,omitempty"`
	GeneratedAt   string             `json:"generated_at"`
	Assets        []Asset            `json:"assets"`
	Findings      []Finding          `json:"findings"`
	Quarantined   []Finding          `json:"quarantined,omitempty"`
	Retired       []RetiredFinding   `json:"retired,omitempty"`
	Edges         []Edge             `json:"edges"`
	ChokePoints   []ChokePoint       `json:"choke_points,omitempty"`
	Mitigations   []MitigationAction `json:"mitigations,omitempty"`
	Audit         []TruthAudit       `json:"truth_audit,omitempty"`
}

// RetiredFinding records a finding automatically retired by governance status,
// explicit expiration timestamp, or TTL policy during compilation.
type RetiredFinding struct {
	FindingID string `json:"finding_id"`
	Title     string `json:"title,omitempty"`
	RoutePath string `json:"route_path,omitempty"`
	Status    string `json:"status"`
	Reason    string `json:"reason"`
	RetiredAt string `json:"retired_at,omitempty"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

// Asset describes a target host or service extracted from pre-pentest reports.
type Asset struct {
	ID             string   `json:"asset_id"`
	Name           string   `json:"name"`
	Kind           string   `json:"kind"`
	Hostname       string   `json:"hostname"`
	InternalDomain string   `json:"internal_domain,omitempty"`
	AddressOrPath  string   `json:"address_or_path,omitempty"`
	Ports          []int    `json:"ports,omitempty"`
	Technologies   []string `json:"technologies,omitempty"`
	ServerHeader   string   `json:"server_header,omitempty"`
	CrownJewelTier int      `json:"crown_jewel_tier"`
	Notes          string   `json:"notes,omitempty"`
}

// Finding represents a normalized, TruthGate-evaluated vulnerability finding.
type Finding struct {
	ID                    string   `json:"finding_id"`
	Title                 string   `json:"title"`
	Severity              string   `json:"severity"`
	Confidence            string   `json:"confidence"`
	VulnType              string   `json:"vuln_type"`
	CWE                   []string `json:"cwe,omitempty"`
	CVSS                  float64  `json:"cvss,omitempty"`
	AssetID               string   `json:"asset_id,omitempty"`
	Host                  string   `json:"host,omitempty"`
	RoutePath             string   `json:"route_path,omitempty"`
	Param                 string   `json:"param,omitempty"`
	Methods               []string `json:"methods,omitempty"`
	RawLocation           string   `json:"raw_location,omitempty"`
	Wave                  string   `json:"wave,omitempty"`
	Owner                 string   `json:"owner,omitempty"`
	CompletenessTier      string   `json:"completeness_tier,omitempty"`
	POCVerified           bool     `json:"poc_verified"`
	EvidenceCount         int      `json:"evidence_count"`
	ReviewerSigned        bool     `json:"reviewer_signed,omitempty"`
	Disposition           string   `json:"disposition"`
	ActionClass           string   `json:"action_class"`
	FrictionCost          int      `json:"friction_cost"`
	MitreTechnique        string   `json:"mitre_technique,omitempty"`
	ExploitPattern        string   `json:"exploit_pattern,omitempty"`
	LegitimateRegex       string   `json:"legitimate_regex,omitempty"`
	BoundaryGuardStripped bool     `json:"boundary_guard_stripped,omitempty"`
	BoundaryGuardCode     string   `json:"boundary_guard_code,omitempty"`
	Reasons               []string `json:"reasons,omitempty"`
}

// Edge models a directed transition in the attack-defense flow graph.
type Edge struct {
	ID          string `json:"edge_id"`
	From        string `json:"from"`
	To          string `json:"to"`
	FindingID   string `json:"finding_id,omitempty"`
	Layer       string `json:"layer"`
	Capacity    int    `json:"capacity"`
	ActionClass string `json:"action_class,omitempty"`
	RoutePath   string `json:"route_path,omitempty"`
	Description string `json:"description,omitempty"`
}

// ChokePoint identifies a minimum-cut edge separating external entry from crown jewels.
type ChokePoint struct {
	EdgeID      string `json:"edge_id"`
	From        string `json:"from"`
	To          string `json:"to"`
	FindingID   string `json:"finding_id,omitempty"`
	Layer       string `json:"layer"`
	Cost        int    `json:"cost"`
	ActionClass string `json:"action_class,omitempty"`
	RoutePath   string `json:"route_path,omitempty"`
	Description string `json:"description,omitempty"`
}

// MitigationAction describes a concrete compiled defensive control derived from a finding.
type MitigationAction struct {
	FindingID   string   `json:"finding_id"`
	AssetID     string   `json:"asset_id,omitempty"`
	Host        string   `json:"host,omitempty"`
	RoutePath   string   `json:"route_path,omitempty"`
	Param       string   `json:"param,omitempty"`
	ActionClass string   `json:"action_class"`
	Layer       string   `json:"layer"`
	Priority    string   `json:"priority"`
	TTLDays     int      `json:"ttl_days"`
	Summary     string   `json:"summary"`
	Targets     []string `json:"targets,omitempty"`
}

// TruthAudit records the deterministic TruthGate verdict and rule trace for one finding.
type TruthAudit struct {
	FindingID     string   `json:"finding_id"`
	Disposition   string   `json:"disposition"`
	ActionClass   string   `json:"action_class,omitempty"`
	RulesFired    []string `json:"rules_fired,omitempty"`
	Reasons       []string `json:"reasons,omitempty"`
	StrippedGuard bool     `json:"stripped_guard,omitempty"`
}

// NormalizeSeverity canonicalizes severity labels to critical|high|medium|low|info.
func NormalizeSeverity(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical", "crit":
		return "critical"
	case "high":
		return "high"
	case "medium", "moderate", "med":
		return "medium"
	case "low":
		return "low"
	default:
		return "info"
	}
}

// SeverityRank returns an integer ordering where higher means more severe.
func SeverityRank(sev string) int {
	switch NormalizeSeverity(sev) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	default:
		return 1
	}
}
