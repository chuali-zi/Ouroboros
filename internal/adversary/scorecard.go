// Package adversary implements the Ouroboros v7.0.0 Autonomous Adversary
// Gauntlet: a pure-Go, zero-dependency, loopback-only 5-archetype adversarial
// simulation and offline forensics verification harness.
package adversary

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
)

const (
	// SchemaVersion identifies the Ouroboros Gauntlet Scorecard JSON schema.
	SchemaVersion = "ouroboros-gauntlet-v1"

	// Version is the semantic version of the Ouroboros adversary gauntlet engine.
	Version = "v7.0.0"
)

// ArchetypeResult captures execution, defense attribution, and verification
// outcomes for a single autonomous adversary or benign production archetype.
type ArchetypeResult struct {
	Name                    string   `json:"name"`
	Category                string   `json:"category"`
	Passed                  bool     `json:"passed"`
	DurationMS              float64  `json:"duration_ms"`
	Requests                int      `json:"requests"`
	Workers                 int      `json:"workers"`
	CampaignID              string   `json:"campaign_id,omitempty"`
	MaxDepth                int      `json:"max_depth"`
	Cycles                  int      `json:"cycles"`
	VerdictTier             string   `json:"verdict_tier,omitempty"`
	EdgeAutoDiverts         uint64   `json:"edge_auto_diverts,omitempty"`
	FailOpenChecks          int      `json:"fail_open_checks,omitempty"`
	FailOpenPassed          int      `json:"fail_open_passed,omitempty"`
	CrossProtocolChecks     int      `json:"cross_protocol_checks,omitempty"`
	CrossProtocolAttributed int      `json:"cross_protocol_attributed,omitempty"`
	MTTDMS                  float64  `json:"mttd_ms,omitempty"`
	MTTCMS                  float64  `json:"mttc_ms,omitempty"`
	SignalsObserved         []string `json:"signals_observed"`
	MITRETechniques         []string `json:"mitre_techniques"`
	ChannelsVerified        []string `json:"channels_verified"`
	Summary                 string   `json:"summary"`
	Failures                []string `json:"failures"`
}

// GauntletScorecard is the deterministic, schema-versioned evaluation scorecard
// produced by Run across all 5 adversarial and benign production archetypes
// plus offline forensics.Analyze verification.
type GauntletScorecard struct {
	SchemaVersion                string            `json:"schema_version"`
	Version                      string            `json:"version"`
	ScenarioID                   string            `json:"scenario_id"`
	Seed                         uint64            `json:"seed"`
	Passed                       bool              `json:"passed"`
	Grade                        string            `json:"grade"`
	DurationMS                   float64           `json:"duration_ms"`
	AttackRecall                 float64           `json:"attack_recall"`
	BenignFPR                    float64           `json:"benign_fpr"`
	FailOpenRecoveryRate         float64           `json:"fail_open_recovery_rate"`
	CrossProtocolAttributionRate float64           `json:"cross_protocol_attribution_rate"`
	MTTDMS                       float64           `json:"mttd_ms"`
	MTTCMS                       float64           `json:"mttc_ms"`
	AvgEstADCR                   float64           `json:"avg_est_adcr"`
	EstAttackerTokensBurned      uint64            `json:"est_attacker_tokens_burned"`
	MITRETechniquesCovered       []string          `json:"mitre_techniques_covered"`
	HoneyTokenChannelsVerified   []string          `json:"honeytoken_channels_verified"`
	ForensicsRecordsParsed       int               `json:"forensics_records_parsed"`
	ForensicsParseErrors         int               `json:"forensics_parse_errors"`
	Archetypes                   []ArchetypeResult `json:"archetypes"`
	Failures                     []string          `json:"failures"`
}

// FormatJSON renders the scorecard as deterministic indented JSON, clamping
// any non-finite float (NaN, +Inf, -Inf) to 0 and guaranteeing non-nil slices.
func (sc *GauntletScorecard) FormatJSON() ([]byte, error) {
	norm := sc.normalized()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(norm); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// FormatText renders a compact, human-readable terminal report of the gauntlet
// scorecard with control characters sanitized for safe terminal output.
func (sc *GauntletScorecard) FormatText() string {
	norm := sc.normalized()
	status := "FAIL"
	if norm.Passed {
		status = "PASS"
	}

	var b strings.Builder
	b.Grow(1536)
	fmt.Fprintf(&b, "Ouroboros Adversary Gauntlet %s [%s] grade=%s schema=%s scenario=%s seed=%d duration=%.2fms\n",
		sanitizeLine(norm.Version),
		status,
		sanitizeLine(norm.Grade),
		sanitizeLine(norm.SchemaVersion),
		sanitizeLine(norm.ScenarioID),
		norm.Seed,
		norm.DurationMS,
	)
	fmt.Fprintf(&b, "KPIs:      attack_recall=%.4f benign_fpr=%.4f fail_open=%.4f cross_protocol=%.4f\n",
		norm.AttackRecall,
		norm.BenignFPR,
		norm.FailOpenRecoveryRate,
		norm.CrossProtocolAttributionRate,
	)
	fmt.Fprintf(&b, "Timing:    mttd=%.2fms mttc=%.2fms avg_est_adcr=%.2f est_attacker_tokens_burned=%d\n",
		norm.MTTDMS,
		norm.MTTCMS,
		norm.AvgEstADCR,
		norm.EstAttackerTokensBurned,
	)
	fmt.Fprintf(&b, "Forensics: records_parsed=%d parse_errors=%d mitre=%d channels=%d\n",
		norm.ForensicsRecordsParsed,
		norm.ForensicsParseErrors,
		len(norm.MITRETechniquesCovered),
		len(norm.HoneyTokenChannelsVerified),
	)
	if len(norm.MITRETechniquesCovered) > 0 {
		fmt.Fprintf(&b, "MITRE:     %s\n", sanitizeLine(strings.Join(norm.MITRETechniquesCovered, ", ")))
	}
	if len(norm.HoneyTokenChannelsVerified) > 0 {
		fmt.Fprintf(&b, "Channels:  %s\n", sanitizeLine(strings.Join(norm.HoneyTokenChannelsVerified, ", ")))
	}
	b.WriteString("Archetypes:\n")
	for _, ar := range norm.Archetypes {
		aStatus := "FAIL"
		if ar.Passed {
			aStatus = "PASS"
		}
		fmt.Fprintf(&b, "  - %-18s [%s] cat=%-6s reqs=%d workers=%d depth=%d cycles=%d tier=%s dur=%.2fms %s\n",
			sanitizeLine(ar.Name),
			aStatus,
			sanitizeLine(ar.Category),
			ar.Requests,
			ar.Workers,
			ar.MaxDepth,
			ar.Cycles,
			sanitizeLine(nonEmptyOrDash(ar.VerdictTier)),
			ar.DurationMS,
			sanitizeLine(ar.Summary),
		)
	}
	if len(norm.Failures) > 0 {
		b.WriteString("Failures:\n")
		for _, f := range norm.Failures {
			fmt.Fprintf(&b, "  - %s\n", sanitizeLine(f))
		}
	}
	return b.String()
}

// FormatMarkdown renders a deterministic GitHub-Flavored Markdown gauntlet
// report with strict pipe/newline/control-character escaping in every cell.
func (sc *GauntletScorecard) FormatMarkdown() string {
	norm := sc.normalized()
	status := "FAIL"
	if norm.Passed {
		status = "PASS"
	}

	var b strings.Builder
	b.Grow(2048)
	b.WriteString("# Ouroboros Autonomous Adversary Gauntlet Scorecard\n\n")
	fmt.Fprintf(&b, "- **Status**: `%s` (Grade: `%s`)\n", status, sanitizeMarkdownInline(norm.Grade))
	fmt.Fprintf(&b, "- **Schema**: `%s` | **Version**: `%s`\n", sanitizeMarkdownInline(norm.SchemaVersion), sanitizeMarkdownInline(norm.Version))
	fmt.Fprintf(&b, "- **Scenario**: `%s` | **Seed**: `%d` | **Duration**: `%.2f ms`\n\n",
		sanitizeMarkdownInline(nonEmptyOrDash(norm.ScenarioID)), norm.Seed, norm.DurationMS)

	b.WriteString("## Executive KPIs\n\n")
	b.WriteString("| Metric | Value | Target |\n")
	b.WriteString("| --- | ---: | --- |\n")
	fmt.Fprintf(&b, "| Attack Recall | %.4f | 1.0000 |\n", norm.AttackRecall)
	fmt.Fprintf(&b, "| Benign False Positive Rate (FPR) | %.4f | 0.0000 |\n", norm.BenignFPR)
	fmt.Fprintf(&b, "| Fail-Open Recovery Rate | %.4f | 1.0000 |\n", norm.FailOpenRecoveryRate)
	fmt.Fprintf(&b, "| Cross-Protocol Attribution Rate | %.4f | 1.0000 |\n", norm.CrossProtocolAttributionRate)
	fmt.Fprintf(&b, "| Mean Time To Detect (MTTD) | %.2f ms | < 500 ms |\n", norm.MTTDMS)
	fmt.Fprintf(&b, "| Mean Time To Contain (MTTC) | %.2f ms | < 1000 ms |\n", norm.MTTCMS)
	fmt.Fprintf(&b, "| Average Est. ADCR | %.2f | > 0 |\n", norm.AvgEstADCR)
	fmt.Fprintf(&b, "| Est. Attacker Tokens Burned | %d | > 0 |\n", norm.EstAttackerTokensBurned)
	fmt.Fprintf(&b, "| Forensics Records Parsed / Errors | %d / %d | > 0 / 0 |\n", norm.ForensicsRecordsParsed, norm.ForensicsParseErrors)
	fmt.Fprintf(&b, "| MITRE ATT&CK Techniques Covered | %d | >= 8 |\n", len(norm.MITRETechniquesCovered))
	fmt.Fprintf(&b, "| HoneyToken Channels Verified | %d | >= 12 |\n\n", len(norm.HoneyTokenChannelsVerified))

	b.WriteString("## Archetype Breakdown\n\n")
	b.WriteString("| Archetype | Category | Status | Requests | Workers | Depth / Cycles | Tier | Duration (ms) | Summary |\n")
	b.WriteString("| --- | --- | --- | ---: | ---: | ---: | --- | ---: | --- |\n")
	for _, ar := range norm.Archetypes {
		aStatus := "FAIL"
		if ar.Passed {
			aStatus = "PASS"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %d | %d | %d / %d | %s | %.2f | %s |\n",
			escapeMarkdownCell(nonEmptyOrDash(ar.Name)),
			escapeMarkdownCell(nonEmptyOrDash(ar.Category)),
			aStatus,
			ar.Requests,
			ar.Workers,
			ar.MaxDepth,
			ar.Cycles,
			escapeMarkdownCell(nonEmptyOrDash(ar.VerdictTier)),
			ar.DurationMS,
			escapeMarkdownCell(nonEmptyOrDash(ar.Summary)),
		)
	}
	b.WriteByte('\n')

	b.WriteString("## Coverage Details\n\n")
	fmt.Fprintf(&b, "- **MITRE ATT&CK (%d)**: `%s`\n",
		len(norm.MITRETechniquesCovered),
		sanitizeMarkdownInline(nonEmptyOrDash(strings.Join(norm.MITRETechniquesCovered, ", "))),
	)
	fmt.Fprintf(&b, "- **HoneyToken Channels (%d)**: `%s`\n",
		len(norm.HoneyTokenChannelsVerified),
		sanitizeMarkdownInline(nonEmptyOrDash(strings.Join(norm.HoneyTokenChannelsVerified, ", "))),
	)

	if len(norm.Failures) > 0 {
		b.WriteString("\n## Failures\n\n")
		for _, f := range norm.Failures {
			fmt.Fprintf(&b, "- %s\n", escapeMarkdownCell(f))
		}
	}

	return b.String()
}

func (sc *GauntletScorecard) normalized() GauntletScorecard {
	if sc == nil {
		return GauntletScorecard{
			SchemaVersion:              SchemaVersion,
			Version:                    Version,
			Grade:                      "F",
			MITRETechniquesCovered:     []string{},
			HoneyTokenChannelsVerified: []string{},
			Archetypes:                 []ArchetypeResult{},
			Failures:                   []string{},
		}
	}
	out := *sc
	if strings.TrimSpace(out.SchemaVersion) == "" {
		out.SchemaVersion = SchemaVersion
	}
	if strings.TrimSpace(out.Version) == "" {
		out.Version = Version
	}
	if strings.TrimSpace(out.Grade) == "" {
		out.Grade = computeGrade(out)
	}
	out.DurationMS = sanitizeFloat(out.DurationMS)
	out.AttackRecall = sanitizeFloat(out.AttackRecall)
	out.BenignFPR = sanitizeFloat(out.BenignFPR)
	out.FailOpenRecoveryRate = sanitizeFloat(out.FailOpenRecoveryRate)
	out.CrossProtocolAttributionRate = sanitizeFloat(out.CrossProtocolAttributionRate)
	out.MTTDMS = sanitizeFloat(out.MTTDMS)
	out.MTTCMS = sanitizeFloat(out.MTTCMS)
	out.AvgEstADCR = sanitizeFloat(out.AvgEstADCR)

	out.MITRETechniquesCovered = sortedUniqueStrings(out.MITRETechniquesCovered)
	out.HoneyTokenChannelsVerified = sortedUniqueStrings(out.HoneyTokenChannelsVerified)
	out.Failures = nonNilStrings(out.Failures)

	if len(out.Archetypes) == 0 {
		out.Archetypes = []ArchetypeResult{}
	} else {
		cloned := make([]ArchetypeResult, len(out.Archetypes))
		for i, ar := range out.Archetypes {
			ar.DurationMS = sanitizeFloat(ar.DurationMS)
			ar.MTTDMS = sanitizeFloat(ar.MTTDMS)
			ar.MTTCMS = sanitizeFloat(ar.MTTCMS)
			ar.SignalsObserved = sortedUniqueStrings(ar.SignalsObserved)
			ar.MITRETechniques = sortedUniqueStrings(ar.MITRETechniques)
			ar.ChannelsVerified = sortedUniqueStrings(ar.ChannelsVerified)
			ar.Failures = nonNilStrings(ar.Failures)
			cloned[i] = ar
		}
		out.Archetypes = cloned
	}

	return out
}

func computeGrade(sc GauntletScorecard) string {
	recall := sanitizeFloat(sc.AttackRecall)
	fpr := sanitizeFloat(sc.BenignFPR)
	failOpen := sanitizeFloat(sc.FailOpenRecoveryRate)
	crossProto := sanitizeFloat(sc.CrossProtocolAttributionRate)

	switch {
	case sc.Passed &&
		recall >= 1.0 &&
		fpr == 0.0 &&
		failOpen >= 1.0 &&
		crossProto >= 1.0 &&
		len(sc.MITRETechniquesCovered) >= 8 &&
		len(sc.HoneyTokenChannelsVerified) >= 12 &&
		sc.ForensicsRecordsParsed > 0 &&
		sc.ForensicsParseErrors == 0 &&
		len(sc.Failures) == 0:
		return "A+"
	case recall >= 0.90 && fpr == 0.0 && failOpen >= 0.90 && crossProto >= 0.85 && sc.ForensicsParseErrors == 0:
		return "A"
	case recall >= 0.75 && fpr <= 0.05 && failOpen >= 0.66:
		return "B"
	case recall >= 0.50 && fpr <= 0.15:
		return "C"
	default:
		return "F"
	}
}

func sanitizeFloat(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v == 0 {
		return 0
	}
	return v
}

func round2(v float64) float64 {
	v = sanitizeFloat(v)
	r := math.Round(v*100) / 100
	if r == 0 {
		return 0
	}
	return r
}

func round4(v float64) float64 {
	v = sanitizeFloat(v)
	r := math.Round(v*10000) / 10000
	if r == 0 {
		return 0
	}
	return r
}

func sortedUniqueStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

func nonNilStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func nonEmptyOrDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func sanitizeLine(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\r', '\n', '\t':
			b.WriteByte(' ')
		default:
			if c < 0x20 || c == 0x7f {
				continue
			}
			b.WriteByte(c)
		}
	}
	return b.String()
}

func escapeMarkdownCell(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\\':
			b.WriteString(`\\`)
		case '|':
			b.WriteString(`\|`)
		case '`':
			b.WriteString("\\`")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '\r', '\n', '\t':
			b.WriteByte(' ')
		default:
			if c < 0x20 || c == 0x7f {
				continue
			}
			b.WriteByte(c)
		}
	}
	return b.String()
}

func sanitizeMarkdownInline(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\r', '\n', '\t':
			b.WriteByte(' ')
		case '`':
			b.WriteByte('\'')
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		default:
			if c < 0x20 || c == 0x7f {
				continue
			}
			b.WriteByte(c)
		}
	}
	return b.String()
}
