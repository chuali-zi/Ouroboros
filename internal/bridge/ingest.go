package bridge

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"slices"
	"strings"
)

const (
	// MaxIngestBytes caps single input JSON documents at 16 MiB.
	MaxIngestBytes int64 = 16 << 20

	SchemaZhuyinBundle        = "zhuyin.assessment-bundle.v1"
	SchemaZhuyinDefenseReport = "zhuyin.defense-report.v1"
)

// RawAssessment holds normalized pre-TruthGate data ingested from one or more sources.
type RawAssessment struct {
	RunID        string
	SourceEngine string
	Title        string
	GeneratedAt  string
	Targets      []string
	Assets       []RawAsset
	Findings     []RawFinding
	Tasks        []RawTask
}

// RawAsset holds an ingested asset descriptor prior to UAFG reduction.
type RawAsset struct {
	ID            string
	Name          string
	Type          string
	AddressOrPath string
	Technologies  []string
	Notes         string
}

// RawEvidence represents an evidence record attached to a finding.
type RawEvidence struct {
	ID         string
	Kind       string
	Summary    string
	Excerpt    string
	SourcePath string
}

// RawTask describes an assessment worker or reviewer task from a bundle/report.
type RawTask struct {
	TaskID  string
	Role    string
	Status  string
	Outcome string
	Summary string
}

// RawFinding holds a merged finding record prior to TruthGate evaluation.
type RawFinding struct {
	ID                   string
	Title                string
	Severity             string
	Confidence           string
	VulnType             string
	CWE                  []string
	CVSS                 float64
	AssetID              string
	Host                 string
	ExplicitPath         string
	ExplicitParam        string
	Location             string
	Methods              []string
	Description          string
	ObservedImpact       string
	Steps                []string
	Evidence             []RawEvidence
	EvidenceCount        int
	POCVerified          bool
	ReviewerSigned       bool
	CompletenessTier     string
	Wave                 string
	Owner                string
	BoundaryGuardSummary string
	BoundaryGuardLang    string
	BoundaryGuardCode    string
	PermanentFixDiff     string
}

// flexBool unmarshals JSON booleans or strings ("true"/"false"/"unknown") safely.
type flexBool bool

func (b *flexBool) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*b = false
		return nil
	}
	var bv bool
	if err := json.Unmarshal(trimmed, &bv); err == nil {
		*b = flexBool(bv)
		return nil
	}
	var sv string
	if err := json.Unmarshal(trimmed, &sv); err == nil {
		s := strings.ToLower(strings.TrimSpace(sv))
		*b = flexBool(s == "true" || s == "yes" || s == "verified" || s == "1")
		return nil
	}
	*b = false
	return nil
}

// stringList accepts either a JSON string or a JSON array of strings.
type stringList []string

func (sl *stringList) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*sl = nil
		return nil
	}
	var arr []string
	if err := json.Unmarshal(trimmed, &arr); err == nil {
		*sl = arr
		return nil
	}
	var single string
	if err := json.Unmarshal(trimmed, &single); err == nil {
		if strings.TrimSpace(single) != "" {
			*sl = []string{strings.TrimSpace(single)}
		}
		return nil
	}
	return errors.New("expected string or array of strings")
}

// flexText accepts a JSON string, a structured object (extracting summary/mechanism/impact/before/after), or null.
type flexText string

func (ft *flexText) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*ft = ""
		return nil
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		*ft = flexText(strings.TrimSpace(s))
		return nil
	}
	var obj map[string]any
	if err := json.Unmarshal(trimmed, &obj); err == nil {
		preferred := []string{"summary", "mechanism", "impactSummary", "primaryImpact", "explanation", "before", "after", "code"}
		var parts []string
		for _, k := range preferred {
			if v, ok := obj[k].(string); ok && strings.TrimSpace(v) != "" {
				parts = append(parts, strings.TrimSpace(v))
			}
		}
		if len(parts) == 0 {
			for _, k := range sortedKeys(obj) {
				if v, ok := obj[k].(string); ok && strings.TrimSpace(v) != "" {
					parts = append(parts, strings.TrimSpace(v))
				}
			}
		}
		*ft = flexText(strings.Join(parts, " "))
		return nil
	}
	var arr []string
	if err := json.Unmarshal(trimmed, &arr); err == nil {
		*ft = flexText(strings.Join(cleanSteps(arr), " "))
		return nil
	}
	*ft = ""
	return nil
}

// --- Zhuyin Assessment Bundle v1 DTOs ---

type zhuyinBundleDTO struct {
	Schema   string               `json:"schema"`
	Run      zhuyinBundleRunDTO   `json:"run"`
	Assets   []zhuyinAssetDTO     `json:"assets"`
	Findings []zhuyinBundleFinDTO `json:"findings"`
	Tasks    []zhuyinTaskDTO      `json:"tasks"`
}

type zhuyinBundleRunDTO struct {
	SessionID   string   `json:"sessionId"`
	RunNumber   int      `json:"runNumber"`
	Title       string   `json:"title"`
	Mode        string   `json:"mode"`
	Runtime     string   `json:"runtime"`
	Status      string   `json:"status"`
	CompletedAt string   `json:"completedAt"`
	Targets     []string `json:"targets"`
}

type zhuyinAssetDTO struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Type          string   `json:"type"`
	AddressOrPath string   `json:"addressOrPath"`
	Technology    []string `json:"technology"`
	Notes         string   `json:"notes"`
}

type zhuyinBundleFinDTO struct {
	ID                string              `json:"id"`
	Title             string              `json:"title"`
	Classification    zhuyinClassDTO      `json:"classification"`
	VerificationGates zhuyinGatesDTO      `json:"verificationGates"`
	Affected          zhuyinAffectedDTO   `json:"affected"`
	Description       flexText            `json:"description"`
	ObservedImpact    flexText            `json:"observedImpact"`
	Reproduction      zhuyinReproDTO      `json:"reproduction"`
	Evidence          []zhuyinEvidenceDTO `json:"evidence"`
	CompletenessTier  string              `json:"completenessTier"`
}

type zhuyinClassDTO struct {
	Severity   string     `json:"severity"`
	Confidence string     `json:"confidence"`
	VulnType   string     `json:"vulnType"`
	CWE        stringList `json:"cwe"`
	CVSS       struct {
		Score  float64 `json:"score"`
		Vector string  `json:"vector"`
	} `json:"cvss"`
}

type zhuyinGatesDTO struct {
	VulnerableComponentOrCode flexBool `json:"vulnerableComponentOrCode"`
	CallChainReachable        flexBool `json:"callChainReachable"`
	DataFlowReachable         flexBool `json:"dataFlowReachable"`
	POCVerified               flexBool `json:"pocVerified"`
	SanitizerStatus           any      `json:"sanitizerStatus"`
}

type zhuyinAffectedDTO struct {
	AssetID  string `json:"assetId"`
	Location string `json:"location"`
}

type zhuyinReproDTO struct {
	Steps []string `json:"steps"`
}

type zhuyinEvidenceDTO struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	Summary    string `json:"summary"`
	Excerpt    string `json:"excerpt"`
	SourcePath string `json:"sourcePath"`
}

type zhuyinTaskDTO struct {
	TaskID  string `json:"taskId"`
	Role    string `json:"role"`
	Status  string `json:"status"`
	Outcome string `json:"outcome"`
	Summary string `json:"summary"`
}

// --- Zhuyin Defense Report v1 DTOs ---

type zhuyinDefenseReportDTO struct {
	Schema      string `json:"schema"`
	GeneratedAt string `json:"generatedAt"`
	BundleRef   struct {
		SessionID string `json:"sessionId"`
		RunNumber int    `json:"runNumber"`
	} `json:"bundleRef"`
	Overview struct {
		Title   string   `json:"title"`
		Targets []string `json:"targets"`
	} `json:"overview"`
	Findings []zhuyinDefenseFinDTO `json:"findings"`
	Appendix struct {
		Tasks []zhuyinTaskDTO `json:"tasks"`
	} `json:"appendix"`
}

type zhuyinDefenseFinDTO struct {
	ID                string               `json:"id"`
	Title             string               `json:"title"`
	Severity          string               `json:"severity"`
	Confidence        string               `json:"confidence"`
	CVSS              float64              `json:"cvss"`
	CWE               stringList           `json:"cwe"`
	VulnType          string               `json:"vulnType"`
	Affected          zhuyinAffectedDTO    `json:"affected"`
	Owner             string               `json:"owner"`
	Wave              string               `json:"wave"`
	CompletenessTier  string               `json:"completenessTier"`
	VerificationGates zhuyinGatesDTO       `json:"verificationGates"`
	Description       flexText             `json:"description"`
	Impact            flexText             `json:"impact"`
	Reproduction      zhuyinReproDTO       `json:"reproduction"`
	Remediation       zhuyinRemediationDTO `json:"remediation"`
	Evidence          []zhuyinEvidenceDTO  `json:"evidence"`
}

type zhuyinRemediationDTO struct {
	PermanentFix struct {
		Summary          string   `json:"summary"`
		Steps            []string `json:"steps"`
		CodeOrConfigDiff flexText `json:"codeOrConfigDiff"`
	} `json:"permanentFix"`
	BoundaryGuard struct {
		Summary string `json:"summary"`
		Snippet struct {
			Language string `json:"language"`
			Code     string `json:"code"`
		} `json:"snippet"`
	} `json:"boundaryGuard"`
}

// --- Generic JSON DTOs ---

type genericContainerDTO struct {
	RunID           string              `json:"run_id"`
	RunIDCamel      string              `json:"runId"`
	SourceEngine    string              `json:"source_engine"`
	Title           string              `json:"title"`
	GeneratedAt     string              `json:"generated_at"`
	Targets         []string            `json:"targets"`
	Assets          []genericAssetDTO   `json:"assets"`
	Findings        []genericFindingDTO `json:"findings"`
	Vulnerabilities []genericFindingDTO `json:"vulnerabilities"`
	Issues          []genericFindingDTO `json:"issues"`
}

type genericAssetDTO struct {
	ID            string   `json:"id"`
	AssetID       string   `json:"asset_id"`
	Name          string   `json:"name"`
	Type          string   `json:"type"`
	Kind          string   `json:"kind"`
	AddressOrPath string   `json:"addressOrPath"`
	URL           string   `json:"url"`
	Host          string   `json:"host"`
	Hostname      string   `json:"hostname"`
	Technologies  []string `json:"technologies"`
	Technology    []string `json:"technology"`
	Notes         string   `json:"notes"`
}

type genericFindingDTO struct {
	ID                 string            `json:"id"`
	FindingID          string            `json:"finding_id"`
	Title              string            `json:"title"`
	Name               string            `json:"name"`
	Severity           string            `json:"severity"`
	Confidence         string            `json:"confidence"`
	VulnType           string            `json:"vuln_type"`
	VulnTypeCamel      string            `json:"vulnType"`
	Category           string            `json:"category"`
	Type               string            `json:"type"`
	CWE                stringList        `json:"cwe"`
	CVSS               float64           `json:"cvss"`
	AssetID            string            `json:"asset_id"`
	AssetIDCamel       string            `json:"assetId"`
	Host               string            `json:"host"`
	Target             string            `json:"target"`
	Path               string            `json:"path"`
	Route              string            `json:"route"`
	RoutePath          string            `json:"route_path"`
	Endpoint           string            `json:"endpoint"`
	URL                string            `json:"url"`
	Location           string            `json:"location"`
	Param              string            `json:"param"`
	Parameter          string            `json:"parameter"`
	Method             string            `json:"method"`
	Methods            stringList        `json:"methods"`
	Description        string            `json:"description"`
	Steps              stringList        `json:"steps"`
	Reproduction       json.RawMessage   `json:"reproduction"`
	POCVerified        flexBool          `json:"poc_verified"`
	POCVerifiedCamel   flexBool          `json:"pocVerified"`
	Verified           flexBool          `json:"verified"`
	ReviewerSigned     flexBool          `json:"reviewer_signed"`
	EvidenceCount      int               `json:"evidence_count"`
	Evidence           json.RawMessage   `json:"evidence"`
	CompletenessTier   string            `json:"completeness_tier"`
	CompletenessCamel  string            `json:"completenessTier"`
	Wave               string            `json:"wave"`
	Owner              string            `json:"owner"`
	BoundaryGuard      string            `json:"boundary_guard"`
	BoundaryGuardCode  string            `json:"boundary_guard_code"`
}

// ParseBundle parses a zhuyin.assessment-bundle.v1 JSON document.
func ParseBundle(data []byte) (*RawAssessment, error) {
	if int64(len(data)) > MaxIngestBytes {
		return nil, errors.New("bundle exceeds 16 MiB size limit")
	}
	var dto zhuyinBundleDTO
	if err := json.Unmarshal(data, &dto); err != nil {
		return nil, fmt.Errorf("parse bundle: %w", err)
	}
	if dto.Schema != "" && dto.Schema != SchemaZhuyinBundle {
		return nil, fmt.Errorf("unexpected bundle schema %q (expected %q)", dto.Schema, SchemaZhuyinBundle)
	}
	out := &RawAssessment{
		RunID:        buildRunID(dto.Run.SessionID, dto.Run.RunNumber, data),
		SourceEngine: "zhuyin-bundle-v1",
		Title:        strings.TrimSpace(dto.Run.Title),
		GeneratedAt:  strings.TrimSpace(dto.Run.CompletedAt),
		Targets:      dedupStrings(dto.Run.Targets),
	}
	for _, a := range dto.Assets {
		out.Assets = append(out.Assets, RawAsset{
			ID:            strings.TrimSpace(a.ID),
			Name:          strings.TrimSpace(a.Name),
			Type:          firstNonEmpty(strings.TrimSpace(a.Type), "web_app"),
			AddressOrPath: strings.TrimSpace(a.AddressOrPath),
			Technologies:  dedupStrings(a.Technology),
			Notes:         strings.TrimSpace(a.Notes),
		})
	}
	for _, t := range dto.Tasks {
		out.Tasks = append(out.Tasks, RawTask{
			TaskID:  strings.TrimSpace(t.TaskID),
			Role:    strings.ToLower(strings.TrimSpace(t.Role)),
			Status:  strings.ToLower(strings.TrimSpace(t.Status)),
			Outcome: strings.ToLower(strings.TrimSpace(t.Outcome)),
			Summary: strings.TrimSpace(t.Summary),
		})
	}
	for i, f := range dto.Findings {
		ev := convertEvidence(f.Evidence)
		id := strings.TrimSpace(f.ID)
		if id == "" {
			id = fmt.Sprintf("FINDING-%02d", i+1)
		}
		out.Findings = append(out.Findings, RawFinding{
			ID:               id,
			Title:            strings.TrimSpace(f.Title),
			Severity:         NormalizeSeverity(f.Classification.Severity),
			Confidence:       strings.ToLower(strings.TrimSpace(f.Classification.Confidence)),
			VulnType:         strings.ToLower(strings.TrimSpace(f.Classification.VulnType)),
			CWE:              dedupStrings(f.Classification.CWE),
			CVSS:             f.Classification.CVSS.Score,
			AssetID:          strings.TrimSpace(f.Affected.AssetID),
			Location:         strings.TrimSpace(f.Affected.Location),
			Description:      strings.TrimSpace(string(f.Description)),
			ObservedImpact:   strings.TrimSpace(string(f.ObservedImpact)),
			Steps:            cleanSteps(f.Reproduction.Steps),
			Evidence:         ev,
			EvidenceCount:    len(ev),
			POCVerified:      bool(f.VerificationGates.POCVerified),
			CompletenessTier: strings.ToLower(strings.TrimSpace(f.CompletenessTier)),
		})
	}
	synthesizeAssetsIfMissing(out)
	return out, nil
}

// ParseDefenseReport parses a zhuyin.defense-report.v1 JSON document.
func ParseDefenseReport(data []byte) (*RawAssessment, error) {
	if int64(len(data)) > MaxIngestBytes {
		return nil, errors.New("defense report exceeds 16 MiB size limit")
	}
	var dto zhuyinDefenseReportDTO
	if err := json.Unmarshal(data, &dto); err != nil {
		return nil, fmt.Errorf("parse defense report: %w", err)
	}
	if dto.Schema != "" && dto.Schema != SchemaZhuyinDefenseReport {
		return nil, fmt.Errorf("unexpected defense report schema %q (expected %q)", dto.Schema, SchemaZhuyinDefenseReport)
	}
	out := &RawAssessment{
		RunID:        buildRunID(dto.BundleRef.SessionID, dto.BundleRef.RunNumber, data),
		SourceEngine: "zhuyin-defense-report-v1",
		Title:        strings.TrimSpace(dto.Overview.Title),
		GeneratedAt:  strings.TrimSpace(dto.GeneratedAt),
		Targets:      dedupStrings(dto.Overview.Targets),
	}
	for _, t := range dto.Appendix.Tasks {
		out.Tasks = append(out.Tasks, RawTask{
			TaskID:  strings.TrimSpace(t.TaskID),
			Role:    strings.ToLower(strings.TrimSpace(t.Role)),
			Status:  strings.ToLower(strings.TrimSpace(t.Status)),
			Outcome: strings.ToLower(strings.TrimSpace(t.Outcome)),
			Summary: strings.TrimSpace(t.Summary),
		})
	}
	for i, f := range dto.Findings {
		ev := convertEvidence(f.Evidence)
		id := strings.TrimSpace(f.ID)
		if id == "" {
			id = fmt.Sprintf("FINDING-%02d", i+1)
		}
		out.Findings = append(out.Findings, RawFinding{
			ID:                   id,
			Title:                strings.TrimSpace(f.Title),
			Severity:             NormalizeSeverity(f.Severity),
			Confidence:           strings.ToLower(strings.TrimSpace(f.Confidence)),
			VulnType:             strings.ToLower(strings.TrimSpace(f.VulnType)),
			CWE:                  dedupStrings(f.CWE),
			CVSS:                 f.CVSS,
			AssetID:              strings.TrimSpace(f.Affected.AssetID),
			Location:             strings.TrimSpace(f.Affected.Location),
			Description:          strings.TrimSpace(string(f.Description)),
			ObservedImpact:       strings.TrimSpace(string(f.Impact)),
			Steps:                cleanSteps(f.Reproduction.Steps),
			Evidence:             ev,
			EvidenceCount:        len(ev),
			POCVerified:          bool(f.VerificationGates.POCVerified),
			CompletenessTier:     strings.ToLower(strings.TrimSpace(f.CompletenessTier)),
			Wave:                 strings.TrimSpace(f.Wave),
			Owner:                strings.TrimSpace(f.Owner),
			BoundaryGuardSummary: strings.TrimSpace(f.Remediation.BoundaryGuard.Summary),
			BoundaryGuardLang:    strings.TrimSpace(f.Remediation.BoundaryGuard.Snippet.Language),
			BoundaryGuardCode:    strings.TrimSpace(f.Remediation.BoundaryGuard.Snippet.Code),
			PermanentFixDiff:     strings.TrimSpace(string(f.Remediation.PermanentFix.CodeOrConfigDiff)),
		})
	}
	synthesizeAssetsIfMissing(out)
	return out, nil
}

// ParseGeneric parses generic JSON finding arrays or objects.
func ParseGeneric(data []byte) (*RawAssessment, error) {
	if int64(len(data)) > MaxIngestBytes {
		return nil, errors.New("generic input exceeds 16 MiB size limit")
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("empty generic input")
	}

	var container genericContainerDTO
	switch trimmed[0] {
	case '[':
		var list []genericFindingDTO
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, fmt.Errorf("parse generic finding array: %w", err)
		}
		container.Findings = list
	case '{':
		if err := json.Unmarshal(trimmed, &container); err != nil {
			return nil, fmt.Errorf("parse generic finding object: %w", err)
		}
		if len(container.Findings) == 0 {
			if len(container.Vulnerabilities) > 0 {
				container.Findings = container.Vulnerabilities
			} else if len(container.Issues) > 0 {
				container.Findings = container.Issues
			}
		}
	default:
		return nil, errors.New("generic input must be a JSON object or array")
	}

	out := &RawAssessment{
		RunID:        firstNonEmpty(strings.TrimSpace(container.RunID), strings.TrimSpace(container.RunIDCamel), buildRunID("", 0, trimmed)),
		SourceEngine: firstNonEmpty(strings.TrimSpace(container.SourceEngine), "generic-json"),
		Title:        strings.TrimSpace(container.Title),
		GeneratedAt:  strings.TrimSpace(container.GeneratedAt),
		Targets:      dedupStrings(container.Targets),
	}
	for i, a := range container.Assets {
		id := firstNonEmpty(strings.TrimSpace(a.ID), strings.TrimSpace(a.AssetID), fmt.Sprintf("ASSET-%02d", i+1))
		addr := firstNonEmpty(strings.TrimSpace(a.AddressOrPath), strings.TrimSpace(a.URL), strings.TrimSpace(a.Hostname), strings.TrimSpace(a.Host))
		tech := a.Technologies
		if len(tech) == 0 {
			tech = a.Technology
		}
		out.Assets = append(out.Assets, RawAsset{
			ID:            id,
			Name:          firstNonEmpty(strings.TrimSpace(a.Name), addr, id),
			Type:          firstNonEmpty(strings.TrimSpace(a.Type), strings.TrimSpace(a.Kind), "web_app"),
			AddressOrPath: addr,
			Technologies:  dedupStrings(tech),
			Notes:         strings.TrimSpace(a.Notes),
		})
	}
	for i, f := range container.Findings {
		id := firstNonEmpty(strings.TrimSpace(f.ID), strings.TrimSpace(f.FindingID), fmt.Sprintf("GEN-%02d", i+1))
		title := firstNonEmpty(strings.TrimSpace(f.Title), strings.TrimSpace(f.Name), id)
		vulnType := strings.ToLower(firstNonEmpty(strings.TrimSpace(f.VulnType), strings.TrimSpace(f.VulnTypeCamel), strings.TrimSpace(f.Category), strings.TrimSpace(f.Type)))
		loc := firstNonEmpty(strings.TrimSpace(f.Location), strings.TrimSpace(f.URL))
		explicitPath := firstNonEmpty(strings.TrimSpace(f.RoutePath), strings.TrimSpace(f.Path), strings.TrimSpace(f.Route), strings.TrimSpace(f.Endpoint))
		if loc == "" {
			if host := firstNonEmpty(strings.TrimSpace(f.Host), strings.TrimSpace(f.Target)); host != "" && explicitPath != "" {
				if strings.HasPrefix(host, "http://") || strings.HasPrefix(host, "https://") {
					loc = strings.TrimRight(host, "/") + explicitPath
				} else {
					loc = "https://" + host + explicitPath
				}
			} else {
				loc = explicitPath
			}
		}
		steps := cleanSteps(f.Steps)
		if len(steps) == 0 && len(f.Reproduction) > 0 {
			steps = parseGenericSteps(f.Reproduction)
		}
		ev := parseGenericEvidence(f.Evidence)
		evCount := f.EvidenceCount
		if len(ev) > evCount {
			evCount = len(ev)
		}
		var methods []string
		for _, m := range f.Methods {
			if up := strings.ToUpper(strings.TrimSpace(m)); up != "" {
				methods = append(methods, up)
			}
		}
		if len(methods) == 0 && strings.TrimSpace(f.Method) != "" {
			methods = []string{strings.ToUpper(strings.TrimSpace(f.Method))}
		}
		out.Findings = append(out.Findings, RawFinding{
			ID:                id,
			Title:             title,
			Severity:          NormalizeSeverity(f.Severity),
			Confidence:        strings.ToLower(strings.TrimSpace(f.Confidence)),
			VulnType:          vulnType,
			CWE:               dedupStrings(f.CWE),
			CVSS:              f.CVSS,
			AssetID:           firstNonEmpty(strings.TrimSpace(f.AssetID), strings.TrimSpace(f.AssetIDCamel)),
			Host:              firstNonEmpty(strings.TrimSpace(f.Host), strings.TrimSpace(f.Target)),
			ExplicitPath:      explicitPath,
			ExplicitParam:     firstNonEmpty(strings.TrimSpace(f.Param), strings.TrimSpace(f.Parameter)),
			Location:          loc,
			Methods:           dedupStrings(methods),
			Description:       strings.TrimSpace(f.Description),
			Steps:             steps,
			Evidence:          ev,
			EvidenceCount:     evCount,
			POCVerified:       bool(f.POCVerified) || bool(f.POCVerifiedCamel) || bool(f.Verified),
			ReviewerSigned:    bool(f.ReviewerSigned),
			CompletenessTier:  strings.ToLower(firstNonEmpty(strings.TrimSpace(f.CompletenessTier), strings.TrimSpace(f.CompletenessCamel))),
			Wave:              strings.TrimSpace(f.Wave),
			Owner:             strings.TrimSpace(f.Owner),
			BoundaryGuardCode: firstNonEmpty(strings.TrimSpace(f.BoundaryGuardCode), strings.TrimSpace(f.BoundaryGuard)),
		})
	}
	synthesizeAssetsIfMissing(out)
	return out, nil
}

// ParseAuto detects the input schema and dispatches to ParseBundle, ParseDefenseReport, or ParseGeneric.
func ParseAuto(data []byte) (*RawAssessment, error) {
	if int64(len(data)) > MaxIngestBytes {
		return nil, errors.New("input exceeds 16 MiB size limit")
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("empty JSON input")
	}
	if trimmed[0] == '{' {
		var probe struct {
			Schema string `json:"schema"`
		}
		if err := json.Unmarshal(trimmed, &probe); err != nil {
			return nil, fmt.Errorf("parse JSON header: %w", err)
		}
		switch probe.Schema {
		case SchemaZhuyinBundle:
			return ParseBundle(trimmed)
		case SchemaZhuyinDefenseReport:
			return ParseDefenseReport(trimmed)
		}
	}
	return ParseGeneric(trimmed)
}

// LoadSources reads bounded input files and merges defense-report enrichments onto bundle findings by ID.
func LoadSources(bundlePath, reportPath, genericPath string) (*RawAssessment, error) {
	if strings.TrimSpace(bundlePath) == "" && strings.TrimSpace(reportPath) == "" && strings.TrimSpace(genericPath) == "" {
		return nil, errors.New("at least one source (-bundle, -report, or -generic) is required")
	}

	var merged *RawAssessment
	var engines []string

	if strings.TrimSpace(bundlePath) != "" {
		b, err := readBoundedFile(bundlePath, MaxIngestBytes)
		if err != nil {
			return nil, fmt.Errorf("read bundle %q: %w", bundlePath, err)
		}
		parsed, err := ParseBundle(b)
		if err != nil {
			return nil, err
		}
		merged = parsed
		engines = append(engines, parsed.SourceEngine)
	}

	if strings.TrimSpace(reportPath) != "" {
		b, err := readBoundedFile(reportPath, MaxIngestBytes)
		if err != nil {
			return nil, fmt.Errorf("read defense report %q: %w", reportPath, err)
		}
		parsed, err := ParseDefenseReport(b)
		if err != nil {
			return nil, err
		}
		if merged == nil {
			merged = parsed
		} else {
			mergeAssessment(merged, parsed)
		}
		engines = append(engines, parsed.SourceEngine)
	}

	if strings.TrimSpace(genericPath) != "" {
		b, err := readBoundedFile(genericPath, MaxIngestBytes)
		if err != nil {
			return nil, fmt.Errorf("read generic %q: %w", genericPath, err)
		}
		parsed, err := ParseAuto(b)
		if err != nil {
			return nil, err
		}
		if merged == nil {
			merged = parsed
		} else {
			mergeAssessment(merged, parsed)
		}
		engines = append(engines, parsed.SourceEngine)
	}

	merged.SourceEngine = strings.Join(dedupStrings(engines), "+")
	synthesizeAssetsIfMissing(merged)
	return merged, nil
}

func mergeAssessment(base, extra *RawAssessment) {
	if base.RunID == "" {
		base.RunID = extra.RunID
	}
	if base.Title == "" {
		base.Title = extra.Title
	}
	if base.GeneratedAt == "" {
		base.GeneratedAt = extra.GeneratedAt
	}
	base.Targets = dedupStrings(append(base.Targets, extra.Targets...))

	seenAssets := make(map[string]bool, len(base.Assets))
	for _, a := range base.Assets {
		seenAssets[a.ID] = true
	}
	for _, a := range extra.Assets {
		if a.ID != "" && !seenAssets[a.ID] {
			seenAssets[a.ID] = true
			base.Assets = append(base.Assets, a)
		}
	}

	seenTasks := make(map[string]bool, len(base.Tasks))
	for _, t := range base.Tasks {
		if t.TaskID != "" {
			seenTasks[t.TaskID] = true
		}
	}
	for _, t := range extra.Tasks {
		if t.TaskID == "" || !seenTasks[t.TaskID] {
			if t.TaskID != "" {
				seenTasks[t.TaskID] = true
			}
			base.Tasks = append(base.Tasks, t)
		}
	}

	idxByID := make(map[string]int, len(base.Findings))
	for i, f := range base.Findings {
		idxByID[f.ID] = i
	}
	for _, ef := range extra.Findings {
		if idx, ok := idxByID[ef.ID]; ok {
			dst := &base.Findings[idx]
			if dst.Title == "" {
				dst.Title = ef.Title
			}
			if dst.Severity == "" || dst.Severity == "info" && SeverityRank(ef.Severity) > SeverityRank(dst.Severity) {
				dst.Severity = ef.Severity
			}
			if dst.Confidence == "" {
				dst.Confidence = ef.Confidence
			}
			if dst.VulnType == "" {
				dst.VulnType = ef.VulnType
			}
			dst.CWE = dedupStrings(append(dst.CWE, ef.CWE...))
			if dst.CVSS == 0 && ef.CVSS > 0 {
				dst.CVSS = ef.CVSS
			}
			if dst.AssetID == "" {
				dst.AssetID = ef.AssetID
			}
			if dst.Host == "" {
				dst.Host = ef.Host
			}
			if dst.ExplicitPath == "" {
				dst.ExplicitPath = ef.ExplicitPath
			}
			if dst.ExplicitParam == "" {
				dst.ExplicitParam = ef.ExplicitParam
			}
			if dst.Location == "" {
				dst.Location = ef.Location
			}
			if len(dst.Steps) == 0 {
				dst.Steps = ef.Steps
			}
			if len(dst.Evidence) == 0 && len(ef.Evidence) > 0 {
				dst.Evidence = ef.Evidence
			}
			if ef.EvidenceCount > dst.EvidenceCount {
				dst.EvidenceCount = ef.EvidenceCount
			}
			dst.POCVerified = dst.POCVerified || ef.POCVerified
			dst.ReviewerSigned = dst.ReviewerSigned || ef.ReviewerSigned
			if dst.CompletenessTier == "" {
				dst.CompletenessTier = ef.CompletenessTier
			}
			if ef.Wave != "" {
				dst.Wave = ef.Wave
			}
			if ef.Owner != "" {
				dst.Owner = ef.Owner
			}
			if ef.BoundaryGuardSummary != "" {
				dst.BoundaryGuardSummary = ef.BoundaryGuardSummary
			}
			if ef.BoundaryGuardLang != "" {
				dst.BoundaryGuardLang = ef.BoundaryGuardLang
			}
			if ef.BoundaryGuardCode != "" {
				dst.BoundaryGuardCode = ef.BoundaryGuardCode
			}
			if ef.PermanentFixDiff != "" {
				dst.PermanentFixDiff = ef.PermanentFixDiff
			}
		} else {
			idxByID[ef.ID] = len(base.Findings)
			base.Findings = append(base.Findings, ef)
		}
	}
}

func synthesizeAssetsIfMissing(raw *RawAssessment) {
	if len(raw.Assets) > 0 {
		return
	}
	seenHost := make(map[string]bool)
	nextIdx := 1
	addHost := func(id, rawAddr string) {
		host := extractHostname(rawAddr)
		if host == "" || seenHost[host] {
			return
		}
		seenHost[host] = true
		if id == "" {
			id = fmt.Sprintf("ASSET-%02d", nextIdx)
			nextIdx++
		}
		addr := rawAddr
		if !strings.HasPrefix(addr, "http://") && !strings.HasPrefix(addr, "https://") {
			addr = "https://" + host + "/"
		}
		raw.Assets = append(raw.Assets, RawAsset{
			ID:            id,
			Name:          host,
			Type:          "web_app",
			AddressOrPath: addr,
		})
	}
	// Prefer findings' explicit assetID -> host mapping first.
	for _, f := range raw.Findings {
		h := firstNonEmpty(extractHostname(f.Host), extractHostname(f.Location))
		if h != "" {
			addHost(f.AssetID, h)
		}
	}
	for _, t := range raw.Targets {
		addHost("", t)
	}
}

func convertEvidence(list []zhuyinEvidenceDTO) []RawEvidence {
	if len(list) == 0 {
		return nil
	}
	out := make([]RawEvidence, 0, len(list))
	for _, e := range list {
		out = append(out, RawEvidence{
			ID:         strings.TrimSpace(e.ID),
			Kind:       strings.TrimSpace(e.Kind),
			Summary:    strings.TrimSpace(e.Summary),
			Excerpt:    strings.TrimSpace(e.Excerpt),
			SourcePath: strings.TrimSpace(e.SourcePath),
		})
	}
	return out
}

func parseGenericSteps(raw json.RawMessage) []string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var obj struct {
		Steps []string `json:"steps"`
	}
	if err := json.Unmarshal(trimmed, &obj); err == nil && len(obj.Steps) > 0 {
		return cleanSteps(obj.Steps)
	}
	var arr []string
	if err := json.Unmarshal(trimmed, &arr); err == nil {
		return cleanSteps(arr)
	}
	var single string
	if err := json.Unmarshal(trimmed, &single); err == nil && strings.TrimSpace(single) != "" {
		return []string{strings.TrimSpace(single)}
	}
	return nil
}

func parseGenericEvidence(raw json.RawMessage) []RawEvidence {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var objs []zhuyinEvidenceDTO
	if err := json.Unmarshal(trimmed, &objs); err == nil {
		var out []RawEvidence
		for i, o := range objs {
			if o.ID == "" && o.Summary == "" && o.Excerpt == "" && o.SourcePath == "" {
				continue
			}
			id := o.ID
			if id == "" {
				id = fmt.Sprintf("EV-%02d", i+1)
			}
			out = append(out, RawEvidence{
				ID:         id,
				Kind:       o.Kind,
				Summary:    strings.TrimSpace(o.Summary),
				Excerpt:    strings.TrimSpace(o.Excerpt),
				SourcePath: strings.TrimSpace(o.SourcePath),
			})
		}
		if len(out) > 0 {
			return out
		}
	}
	var strs []string
	if err := json.Unmarshal(trimmed, &strs); err == nil {
		var out []RawEvidence
		for i, s := range strs {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			out = append(out, RawEvidence{
				ID:      fmt.Sprintf("EV-%02d", i+1),
				Kind:    "note",
				Excerpt: s,
			})
		}
		return out
	}
	return nil
}

func buildRunID(sessionID string, runNumber int, data []byte) string {
	sid := strings.TrimSpace(sessionID)
	if sid != "" {
		short := sid
		if idx := strings.IndexByte(short, '-'); idx > 0 {
			short = short[:idx]
		}
		if len(short) > 12 {
			short = short[:12]
		}
		short = sanitizeTokenChars(short)
		if short != "" {
			if runNumber > 0 {
				return fmt.Sprintf("zhuyin-tr%d-%s", runNumber, short)
			}
			return "zhuyin-" + short
		}
	}
	sum := sha256.Sum256(data)
	return "bridge-" + hex.EncodeToString(sum[:4])
}

func readBoundedFile(path string, limit int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("expected a regular file")
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("file size %d exceeds limit %d", info.Size(), limit)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("file exceeds size limit %d", limit)
	}
	return b, nil
}

func extractHostname(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// Truncate before CJK or non-URL prose delimiters.
	cut := strings.IndexFunc(s, func(r rune) bool {
		return r > 0x7e || r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '"' || r == '\'' || r == ';'
	})
	if cut >= 0 {
		s = s[:cut]
	}
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		u, err := url.Parse(s)
		if err == nil && u.Hostname() != "" {
			return strings.ToLower(u.Hostname())
		}
	}
	if !strings.HasPrefix(s, "/") && strings.Contains(s, ".") {
		u, err := url.Parse("https://" + s)
		if err == nil && u.Hostname() != "" {
			return strings.ToLower(u.Hostname())
		}
	}
	return ""
}

func cleanSteps(steps []string) []string {
	var out []string
	for _, s := range steps {
		s = strings.TrimSpace(s)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func dedupStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func sanitizeTokenChars(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
