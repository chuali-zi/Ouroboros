package engine

import (
	"fmt"
	"strings"
)

const (
	LogFormatJSONL     = "jsonl"
	LogFormatOCSF      = "ocsf"
	OCSFProductVersion = "v5.2.0"

	ocsfClassDetectionFinding = 2004
	ocsfCategoryFindings      = 2
	ocsfTypeDetectionCreate   = 200401
	ocsfActivityCreate        = 1
)

// ValidateLogFormat checks that format is empty (defaults to jsonl), "jsonl", or "ocsf".
func ValidateLogFormat(format string) error {
	switch format {
	case "", LogFormatJSONL, LogFormatOCSF:
		return nil
	default:
		return fmt.Errorf("invalid log format %q: must be %q or %q", format, LogFormatJSONL, LogFormatOCSF)
	}
}

type OCSFProduct struct {
	Name       string `json:"name"`
	VendorName string `json:"vendor_name"`
	Version    string `json:"version"`
}

type OCSFMetadata struct {
	Version string      `json:"version"`
	Product OCSFProduct `json:"product"`
}

type OCSFFindingInfo struct {
	UID         string   `json:"uid"`
	Title       string   `json:"title"`
	Types       []string `json:"types,omitempty"`
	CreatedTime int64    `json:"created_time"`
}

type OCSFEndpoint struct {
	IP string `json:"ip"`
}

// OCSFFinding represents an OCSF v1.1.0 Detection Finding (class_uid 2004).
type OCSFFinding struct {
	ClassUID    int             `json:"class_uid"`
	CategoryUID int             `json:"category_uid"`
	TypeUID     int             `json:"type_uid"`
	ActivityID  int             `json:"activity_id"`
	SeverityID  int             `json:"severity_id"`
	Time        int64           `json:"time"`
	Message     string          `json:"message"`
	Metadata    OCSFMetadata    `json:"metadata"`
	FindingInfo OCSFFindingInfo `json:"finding_info"`
	SrcEndpoint OCSFEndpoint    `json:"src_endpoint"`
	Unmapped    map[string]any  `json:"unmapped"`
}

func ocsfSeverityID(sev string) int {
	switch strings.ToLower(sev) {
	case SeverityLow:
		return 2
	case SeverityMedium:
		return 3
	case SeverityHigh:
		return 4
	case SeverityCritical:
		return 5
	default:
		return 1 // informational
	}
}

func defaultOCSFMetadata() OCSFMetadata {
	return OCSFMetadata{
		Version: "1.1.0",
		Product: OCSFProduct{
			Name:       "Ouroboros",
			VendorName: "Ouroboros",
			Version:    OCSFProductVersion,
		},
	}
}

// FormatOCSFEvent encodes a telemetry Event as an OCSF Detection Finding (class_uid 2004).
func FormatOCSFEvent(ev Event) OCSFFinding {
	ts := ev.At.UnixMilli()
	types := []string{}
	if ev.RouteKind != "" {
		types = append(types, ev.RouteKind)
	}
	unmapped := map[string]any{
		"record_type":   "event",
		"campaign_id":   ev.CampaignID,
		"worker_id":     ev.WorkerID,
		"rule":          ev.RouteKind,
		"severity":      "info",
		"path":          ev.Path,
		"depth":         ev.Depth,
		"honeytoken_id": ev.HoneyTokenID,
		"method":        ev.Method,
		"status":        ev.Status,
	}
	if ev.VHost != "" {
		unmapped["vhost"] = ev.VHost
	}
	if ev.JA4 != "" {
		unmapped["ja4"] = ev.JA4
	}
	if ev.EpochLag > 0 {
		unmapped["epoch_lag"] = ev.EpochLag
	}
	return OCSFFinding{
		ClassUID:    ocsfClassDetectionFinding,
		CategoryUID: ocsfCategoryFindings,
		TypeUID:     ocsfTypeDetectionCreate,
		ActivityID:  ocsfActivityCreate,
		SeverityID:  1,
		Time:        ts,
		Message:     fmt.Sprintf("%s %s -> %d (%s)", ev.Method, ev.Path, ev.Status, ev.RouteKind),
		Metadata:    defaultOCSFMetadata(),
		FindingInfo: OCSFFindingInfo{
			UID:         fmt.Sprintf("evt-%s-%d", ev.CampaignID, ev.Seq),
			Title:       "Ouroboros Decoy Event: " + ev.RouteKind,
			Types:       types,
			CreatedTime: ts,
		},
		SrcEndpoint: OCSFEndpoint{IP: ev.IP},
		Unmapped:    unmapped,
	}
}

// FormatOCSFSignal encodes an active-defense Signal as an OCSF Detection Finding (class_uid 2004).
func FormatOCSFSignal(sig Signal) OCSFFinding {
	ts := sig.At.UnixMilli()
	sigPath := ""
	for _, pt := range sig.Evidence {
		if strings.HasPrefix(pt.Object, "/") {
			sigPath = pt.Object
			break
		}
	}
	return OCSFFinding{
		ClassUID:    ocsfClassDetectionFinding,
		CategoryUID: ocsfCategoryFindings,
		TypeUID:     ocsfTypeDetectionCreate,
		ActivityID:  ocsfActivityCreate,
		SeverityID:  ocsfSeverityID(sig.Severity),
		Time:        ts,
		Message:     sig.Summary,
		Metadata:    defaultOCSFMetadata(),
		FindingInfo: OCSFFindingInfo{
			UID:         fmt.Sprintf("sig-%s-%d", sig.CampaignID, sig.Seq),
			Title:       sig.Rule,
			Types:       []string{sig.Rule},
			CreatedTime: ts,
		},
		SrcEndpoint: OCSFEndpoint{IP: sig.IP},
		Unmapped: map[string]any{
			"record_type":   "signal",
			"campaign_id":   sig.CampaignID,
			"worker_id":     sig.WorkerID,
			"rule":          sig.Rule,
			"severity":      sig.Severity,
			"path":          sigPath,
			"depth":         sig.Depth,
			"honeytoken_id": sig.HoneyTokenID,
		},
	}
}
