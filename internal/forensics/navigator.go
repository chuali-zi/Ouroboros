package forensics

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// AttackNavigatorVersion identifies the official MITRE ATT&CK Navigator application version.
	AttackNavigatorVersion = "4.5"
	// AttackNavigatorLayerVersion identifies the official MITRE ATT&CK Navigator Layer Format version.
	AttackNavigatorLayerVersion = "4.5"
	// AttackNavigatorAttackVersion identifies the MITRE ATT&CK Enterprise major version (v15.1 -> "15").
	AttackNavigatorAttackVersion = "15"
	// AttackNavigatorDomain identifies the MITRE ATT&CK Enterprise matrix domain.
	AttackNavigatorDomain = "enterprise-attack"
	// AttackNavigatorSchemaVersion identifies the Ouroboros ATT&CK Navigator metadata schema.
	AttackNavigatorSchemaVersion = "ouroboros-attack-navigator-v1"
	// AttackNavigatorProductVersion identifies the Ouroboros release version recorded in Navigator metadata.
	AttackNavigatorProductVersion = "v8.1.0"
	// AttackNavigatorMediaType is the HTTP media type for MITRE ATT&CK Navigator JSON exports.
	AttackNavigatorMediaType = "application/json; charset=utf-8"

	attackNavigatorDefaultName      = "Ouroboros Active-Defense ATT&CK Coverage"
	attackNavigatorSourceOffline    = "forensics_offline"
	attackNavigatorSourceLive       = "console_live"
	attackNavigatorSortingScoreDesc = 3
	attackNavigatorTacticRowBg      = "#dddddd"
	maxAttackNavigatorValidateBytes = 16 << 20
	maxAttackNavigatorCommentBytes  = 512
	maxAttackNavigatorDescBytes     = 512
	maxAttackNavigatorFilterBytes   = 160
	maxAttackNavigatorIndicatorLen  = 96
	maxAttackNavigatorCommentInds   = 5
)

// ErrAttackNavigatorInvalid is returned by ValidateAttackNavigator when a MITRE
// ATT&CK Navigator Layer v4.5 JSON payload violates size, JSON structure,
// non-null array, version/domain/sorting, frozen 14-technique catalog,
// strict ordering, scoring/color, or zero-NUL safety invariants.
var ErrAttackNavigatorInvalid = errors.New("forensics: invalid MITRE ATT&CK Navigator v4.5 layer")

// AttackNavigatorLayer is the official MITRE ATT&CK Navigator Layer Format v4.5
// document emitted by Ouroboros (100% isomorphic across offline forensics and
// the live observer console).
type AttackNavigatorLayer struct {
	Name                          string                     `json:"name"`
	Versions                      AttackNavigatorVersions    `json:"versions"`
	Domain                        string                     `json:"domain"`
	Description                   string                     `json:"description"`
	Filters                       AttackNavigatorFilters     `json:"filters"`
	Sorting                       int                        `json:"sorting"`
	Layout                        AttackNavigatorLayout      `json:"layout"`
	HideDisabled                  bool                       `json:"hideDisabled"`
	Techniques                    []AttackNavigatorTechnique `json:"techniques"`
	Gradient                      AttackNavigatorGradient    `json:"gradient"`
	LegendItems                   []AttackNavigatorLegend    `json:"legendItems"`
	Metadata                      []AttackNavigatorMetadata  `json:"metadata"`
	Links                         []AttackNavigatorLink      `json:"links"`
	ShowTacticRowBackground       bool                       `json:"showTacticRowBackground"`
	TacticRowBackground           string                     `json:"tacticRowBackground"`
	SelectTechniquesAcrossTactics bool                       `json:"selectTechniquesAcrossTactics"`
	SelectSubtechniquesWithParent bool                       `json:"selectSubtechniquesWithParent"`
	SelectVisibleTechniques       bool                       `json:"selectVisibleTechniques"`
}

// AttackNavigatorVersions declares ATT&CK, Navigator, and Layer Format versions.
type AttackNavigatorVersions struct {
	Attack    string `json:"attack"`
	Navigator string `json:"navigator"`
	Layer     string `json:"layer"`
}

// AttackNavigatorFilters specifies target ATT&CK Enterprise platforms.
type AttackNavigatorFilters struct {
	Platforms []string `json:"platforms"`
}

// AttackNavigatorLayout configures visual presentation in ATT&CK Navigator v4.5.
type AttackNavigatorLayout struct {
	Layout                string `json:"layout"`
	AggregateFunction     string `json:"aggregateFunction"`
	ShowID                bool   `json:"showID"`
	ShowName              bool   `json:"showName"`
	ShowAggregateScores   bool   `json:"showAggregateScores"`
	CountUnscored         bool   `json:"countUnscored"`
	ExpandedSubtechniques string `json:"expandedSubtechniques"`
}

// AttackNavigatorTechnique encodes one scored MITRE ATT&CK technique entry in
// the Navigator layer (strictly limited to the 14 frozen Ouroboros techniques).
type AttackNavigatorTechnique struct {
	TechniqueID       string                    `json:"techniqueID"`
	Tactic            string                    `json:"tactic"`
	Score             int                       `json:"score"`
	Color             string                    `json:"color"`
	Comment           string                    `json:"comment"`
	Enabled           bool                      `json:"enabled"`
	Metadata          []AttackNavigatorMetadata `json:"metadata"`
	ShowSubtechniques bool                      `json:"showSubtechniques"`
}

// AttackNavigatorGradient defines the 4-tier Navigator heatmap color ramp.
type AttackNavigatorGradient struct {
	Colors   []string `json:"colors"`
	MinValue int      `json:"minValue"`
	MaxValue int      `json:"maxValue"`
}

// AttackNavigatorLegend defines one legend band in the Navigator footer.
type AttackNavigatorLegend struct {
	Label string `json:"label"`
	Color string `json:"color"`
}

// AttackNavigatorMetadata represents one ordered key/value metadata entry.
type AttackNavigatorMetadata struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// AttackNavigatorLink represents an optional reference link in a Navigator layer.
type AttackNavigatorLink struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

var canonicalNavigatorPlatforms = []string{
	"Linux",
	"Windows",
	"macOS",
	"Containers",
	"IaaS",
	"SaaS",
	"Network",
	"PRE",
}

var canonicalNavigatorGradientColors = []string{
	"#91cf60",
	"#fee08b",
	"#fc8d59",
	"#d73027",
}

var canonicalNavigatorLegendItems = []AttackNavigatorLegend{
	{Label: "Low (1-34)", Color: "#91cf60"},
	{Label: "Medium (35-59)", Color: "#fee08b"},
	{Label: "High (60-79)", Color: "#fc8d59"},
	{Label: "Critical (80-100)", Color: "#d73027"},
}

var mitreTacticToNavigatorKebab = map[string]string{
	"Reconnaissance":      "reconnaissance",
	"Credential Access":   "credential-access",
	"Initial Access":      "initial-access",
	"Discovery":           "discovery",
	"Execution":           "execution",
	"Lateral Movement":    "lateral-movement",
	"Collection":          "collection",
	"Command and Control": "command-and-control",
	"Exfiltration":        "exfiltration",
}

var navigatorTacticBaseScore = map[string]int{
	"reconnaissance":      20,
	"discovery":           30,
	"credential-access":   45,
	"collection":          50,
	"initial-access":      60,
	"execution":           65,
	"command-and-control": 70,
	"lateral-movement":    75,
	"exfiltration":        80,
}

var navigatorExtraSecretMarkers = []struct {
	prefix string
	sep    byte
}{
	{"session_secret=", '='},
	{"credentials=", '='},
	{"credentials:", ':'},
	{"credential=", '='},
	{"credential:", ':'},
	{"maint_tok=", '='},
	{"id_token=", '='},
	{"hl_sid=", '='},
	{"token=", '='},
	{"token:", ':'},
	{"jwt=", '='},
	{"jwt:", ':'},
}

type navTechAccum struct {
	techID     string
	tactic     string
	hits       int
	campaigns  map[string]bool
	indicators map[string]bool
	firstSeen  time.Time
	lastSeen   time.Time
}

// BuildAttackNavigatorLayer constructs a deterministic, credential-redacted
// official MITRE ATT&CK Navigator Layer Format v4.5 document from an offline
// forensic Report and optional campaignFilter without mutating rep.
func BuildAttackNavigatorLayer(rep *Report, campaignFilter string) AttackNavigatorLayer {
	norm := normalizeReport(rep)
	filter := sanitizeSARIFText(campaignFilter, maxAttackNavigatorFilterBytes)
	genAt := normalizeSARIFTimestamp(norm.GeneratedAt, epochZeroRFC3339)

	accMap := make(map[string]*navTechAccum, len(mitreCatalog))
	ensureAcc := func(techID string) *navTechAccum {
		spec, ok := mitreByID[techID]
		if !ok {
			return nil
		}
		if a, exists := accMap[techID]; exists {
			return a
		}
		tactic := mitreTacticToNavigatorKebab[spec.tactic]
		a := &navTechAccum{
			techID:     techID,
			tactic:     tactic,
			campaigns:  make(map[string]bool),
			indicators: make(map[string]bool),
		}
		accMap[techID] = a
		return a
	}

	updateAccTimes := func(a *navTechAccum, firstRaw, lastRaw string) {
		if t := parseNavigatorTime(firstRaw); !t.IsZero() {
			if a.firstSeen.IsZero() || t.Before(a.firstSeen) {
				a.firstSeen = t
			}
			if a.lastSeen.IsZero() || t.After(a.lastSeen) {
				a.lastSeen = t
			}
		}
		if t := parseNavigatorTime(lastRaw); !t.IsZero() {
			if a.firstSeen.IsZero() || t.Before(a.firstSeen) {
				a.firstSeen = t
			}
			if a.lastSeen.IsZero() || t.After(a.lastSeen) {
				a.lastSeen = t
			}
		}
	}

	campaignsTotal := 0

	if filter == "" {
		campaignsTotal = len(norm.Campaigns)
		if campaignsTotal == 0 && norm.Summary.CampaignsTotal > 0 {
			campaignsTotal = norm.Summary.CampaignsTotal
		}

		for _, m := range norm.MITRE {
			a := ensureAcc(m.TechniqueID)
			if a == nil {
				continue
			}
			hits := clampInt(m.Count, 1_000_000_000)
			if hits < 1 {
				hits = 1
			}
			a.hits += hits
			for _, cid := range m.CampaignIDs {
				if cleanCID := sanitizeSARIFText(cid, maxFieldLen); cleanCID != "" {
					a.campaigns[cleanCID] = true
				}
			}
			for _, ind := range m.Indicators {
				if cleanInd := sanitizeNavigatorIndicator(ind); cleanInd != "" {
					a.indicators[cleanInd] = true
				}
			}
			updateAccTimes(a, m.FirstSeen, m.LastSeen)
		}

		// Fallback for summary-only reports where Campaigns are populated without Report.MITRE.
		if len(accMap) == 0 && len(norm.Campaigns) > 0 {
			for _, c := range norm.Campaigns {
				accumulateCampaignTimelineForNavigator(c, ensureAcc, updateAccTimes, nil)
			}
		}
	} else {
		// Build lookup of single-campaign MITRE matches belonging exclusively to filter
		// so single-campaign reports keep 100% parity between unfiltered and filtered views.
		exclusiveMITRE := make(map[string]MITREMatch)
		sharedMITRE := make(map[string]bool)
		for _, m := range norm.MITRE {
			if _, ok := mitreByID[m.TechniqueID]; !ok {
				continue
			}
			if len(m.CampaignIDs) == 1 && m.CampaignIDs[0] == filter {
				exclusiveMITRE[m.TechniqueID] = m
			} else if slices.Contains(m.CampaignIDs, filter) {
				sharedMITRE[m.TechniqueID] = true
			}
		}

		var matchedCamps []CampaignReport
		for _, c := range norm.Campaigns {
			if c.CampaignID == filter {
				matchedCamps = append(matchedCamps, c)
			}
		}
		campaignsTotal = len(matchedCamps)

		seededExclusive := make(map[string]bool, len(exclusiveMITRE))
		for techID, m := range exclusiveMITRE {
			a := ensureAcc(techID)
			if a == nil {
				continue
			}
			hits := clampInt(m.Count, 1_000_000_000)
			if hits < 1 {
				hits = 1
			}
			a.hits += hits
			a.campaigns[filter] = true
			for _, ind := range m.Indicators {
				if cleanInd := sanitizeNavigatorIndicator(ind); cleanInd != "" {
					a.indicators[cleanInd] = true
				}
			}
			updateAccTimes(a, m.FirstSeen, m.LastSeen)
			seededExclusive[techID] = true
		}

		for _, c := range matchedCamps {
			accumulateCampaignTimelineForNavigator(c, ensureAcc, updateAccTimes, seededExclusive)
		}

		// Ensure techniques referenced by sharedMITRE for this filter are preserved even if
		// timeline entries were omitted or capped.
		if len(matchedCamps) > 0 {
			for techID := range sharedMITRE {
				if _, exists := accMap[techID]; exists {
					continue
				}
				a := ensureAcc(techID)
				if a == nil {
					continue
				}
				a.hits = 1
				a.campaigns[filter] = true
				updateAccTimes(a, matchedCamps[0].FirstSeen, matchedCamps[0].LastSeen)
			}
		}
		if campaignsTotal == 0 && len(accMap) > 0 {
			campaignsTotal = 1
		}
	}

	// Build strictly ASCII-ascending techniques slice (max 14 frozen techniques, zero duplicates).
	techIDs := make([]string, 0, len(accMap))
	for id := range accMap {
		techIDs = append(techIDs, id)
	}
	slices.Sort(techIDs)

	techniques := make([]AttackNavigatorTechnique, 0, len(techIDs))
	totalHits := 0
	for _, id := range techIDs {
		a := accMap[id]
		hits := max(1, a.hits)
		totalHits += hits
		campCount := len(a.campaigns)
		score := computeAttackNavigatorScore(a.tactic, hits, campCount)
		color, band := attackNavigatorScoreBand(score)

		inds := sortedKeys(a.indicators)
		if len(inds) > maxAttackNavigatorCommentInds {
			inds = inds[:maxAttackNavigatorCommentInds]
		}
		comment := buildAttackNavigatorComment(hits, campCount, inds)

		meta := make([]AttackNavigatorMetadata, 0, 5)
		meta = append(meta,
			AttackNavigatorMetadata{Name: "hits", Value: strconv.Itoa(hits)},
			AttackNavigatorMetadata{Name: "campaigns", Value: strconv.Itoa(campCount)},
			AttackNavigatorMetadata{Name: "severity_band", Value: band},
		)
		if !a.firstSeen.IsZero() {
			meta = append(meta, AttackNavigatorMetadata{Name: "first_seen", Value: a.firstSeen.UTC().Format(time.RFC3339)})
		}
		if !a.lastSeen.IsZero() {
			meta = append(meta, AttackNavigatorMetadata{Name: "last_seen", Value: a.lastSeen.UTC().Format(time.RFC3339)})
		}

		techniques = append(techniques, AttackNavigatorTechnique{
			TechniqueID:       id,
			Tactic:            a.tactic,
			Score:             score,
			Color:             color,
			Comment:           comment,
			Enabled:           true,
			Metadata:          meta,
			ShowSubtechniques: false,
		})
	}

	layerName := attackNavigatorDefaultName
	if filter != "" {
		layerName = attackNavigatorDefaultName + " (" + filter + ")"
	}

	desc := buildAttackNavigatorDescription(filter, campaignsTotal, len(techniques), totalHits, attackNavigatorSourceOffline, genAt)

	topMetadata := []AttackNavigatorMetadata{
		{Name: "schema_version", Value: AttackNavigatorSchemaVersion},
		{Name: "ouroboros_version", Value: AttackNavigatorProductVersion},
		{Name: "source", Value: attackNavigatorSourceOffline},
		{Name: "generated_at", Value: genAt},
		{Name: "campaign_filter", Value: filter},
		{Name: "campaigns_total", Value: strconv.Itoa(campaignsTotal)},
		{Name: "techniques_covered", Value: strconv.Itoa(len(techniques)) + "/" + strconv.Itoa(len(mitreCatalog))},
	}

	return AttackNavigatorLayer{
		Name: layerName,
		Versions: AttackNavigatorVersions{
			Attack:    AttackNavigatorAttackVersion,
			Navigator: AttackNavigatorVersion,
			Layer:     AttackNavigatorLayerVersion,
		},
		Domain:      AttackNavigatorDomain,
		Description: desc,
		Filters: AttackNavigatorFilters{
			Platforms: slices.Clone(canonicalNavigatorPlatforms),
		},
		Sorting: attackNavigatorSortingScoreDesc,
		Layout: AttackNavigatorLayout{
			Layout:                "side",
			AggregateFunction:     "max",
			ShowID:                true,
			ShowName:              true,
			ShowAggregateScores:   false,
			CountUnscored:         false,
			ExpandedSubtechniques: "none",
		},
		HideDisabled: false,
		Techniques:   techniques,
		Gradient: AttackNavigatorGradient{
			Colors:   slices.Clone(canonicalNavigatorGradientColors),
			MinValue: 0,
			MaxValue: 100,
		},
		LegendItems:                   slices.Clone(canonicalNavigatorLegendItems),
		Metadata:                      topMetadata,
		Links:                         []AttackNavigatorLink{},
		ShowTacticRowBackground:       true,
		TacticRowBackground:           attackNavigatorTacticRowBg,
		SelectTechniquesAcrossTactics: true,
		SelectSubtechniquesWithParent: false,
		SelectVisibleTechniques:       false,
	}
}

// RenderAttackNavigator builds a MITRE ATT&CK Navigator Layer Format v4.5
// document from rep and campaignFilter and encodes it as deterministic 2-space
// indented JSON with SetEscapeHTML(false) and a trailing LF.
func RenderAttackNavigator(rep *Report, campaignFilter string) ([]byte, error) {
	layer := BuildAttackNavigatorLayer(rep, campaignFilter)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(layer); err != nil {
		return nil, fmt.Errorf("forensics: encode ATT&CK Navigator layer: %w", err)
	}
	return buf.Bytes(), nil
}

// ValidateAttackNavigator strictly validates an official MITRE ATT&CK Navigator
// Layer Format v4.5 JSON payload emitted by Ouroboros (offline forensics or live
// console). It enforces the 16 MiB size bound, zero NUL/control bytes, strict
// single-object JSON without trailing tokens, non-null arrays, exact v4.5/v15
// versions, enterprise-attack domain, sorting=3, strictly ascending unique
// technique IDs within the 14 frozen techniques, valid kebab-case tactics,
// score 1..100, #rrggbb colors, enabled=true, showSubtechniques=false,
// <=512B comments, and canonical top-level metadata.
func ValidateAttackNavigator(raw []byte) error {
	if len(raw) == 0 {
		return fmt.Errorf("%w: empty payload", ErrAttackNavigatorInvalid)
	}
	if len(raw) > maxAttackNavigatorValidateBytes {
		return fmt.Errorf("%w: payload size %d exceeds %d bytes", ErrAttackNavigatorInvalid, len(raw), maxAttackNavigatorValidateBytes)
	}
	if bytes.IndexByte(raw, 0) >= 0 {
		return fmt.Errorf("%w: payload contains NUL byte", ErrAttackNavigatorInvalid)
	}

	var generic any
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&generic); err != nil {
		return fmt.Errorf("%w: malformed JSON: %w", ErrAttackNavigatorInvalid, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: trailing data after JSON object", ErrAttackNavigatorInvalid)
	}

	rootObj, ok := generic.(map[string]any)
	if !ok {
		return fmt.Errorf("%w: root must be a JSON object", ErrAttackNavigatorInvalid)
	}
	if err := validateNavigatorRawTree(rootObj); err != nil {
		return err
	}

	var doc AttackNavigatorLayer
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("%w: decode AttackNavigatorLayer: %w", ErrAttackNavigatorInvalid, err)
	}

	if strings.TrimSpace(doc.Name) == "" {
		return fmt.Errorf("%w: name must be non-empty", ErrAttackNavigatorInvalid)
	}
	if doc.Versions.Attack != AttackNavigatorAttackVersion ||
		doc.Versions.Navigator != AttackNavigatorVersion ||
		doc.Versions.Layer != AttackNavigatorLayerVersion {
		return fmt.Errorf("%w: unexpected versions (%q/%q/%q), want (%q/%q/%q)",
			ErrAttackNavigatorInvalid,
			doc.Versions.Attack, doc.Versions.Navigator, doc.Versions.Layer,
			AttackNavigatorAttackVersion, AttackNavigatorVersion, AttackNavigatorLayerVersion)
	}
	if doc.Domain != AttackNavigatorDomain {
		return fmt.Errorf("%w: unexpected domain %q, want %q", ErrAttackNavigatorInvalid, doc.Domain, AttackNavigatorDomain)
	}
	if doc.Sorting != attackNavigatorSortingScoreDesc {
		return fmt.Errorf("%w: unexpected sorting=%d, want %d", ErrAttackNavigatorInvalid, doc.Sorting, attackNavigatorSortingScoreDesc)
	}
	if doc.HideDisabled {
		return fmt.Errorf("%w: hideDisabled must be false", ErrAttackNavigatorInvalid)
	}
	if doc.Layout.Layout != "side" ||
		doc.Layout.AggregateFunction != "max" ||
		!doc.Layout.ShowID ||
		!doc.Layout.ShowName ||
		doc.Layout.ExpandedSubtechniques != "none" {
		return fmt.Errorf("%w: invalid layout configuration: %+v", ErrAttackNavigatorInvalid, doc.Layout)
	}
	if len(doc.Filters.Platforms) == 0 {
		return fmt.Errorf("%w: filters.platforms must be non-empty", ErrAttackNavigatorInvalid)
	}
	for i, plat := range doc.Filters.Platforms {
		if strings.TrimSpace(plat) == "" {
			return fmt.Errorf("%w: filters.platforms[%d] must be non-empty", ErrAttackNavigatorInvalid, i)
		}
	}

	if len(doc.Gradient.Colors) == 0 || doc.Gradient.MinValue != 0 || doc.Gradient.MaxValue != 100 {
		return fmt.Errorf("%w: invalid gradient configuration: %+v", ErrAttackNavigatorInvalid, doc.Gradient)
	}
	for i, c := range doc.Gradient.Colors {
		if !isValidHexColor(c) {
			return fmt.Errorf("%w: gradient.colors[%d]=%q is not valid #rrggbb", ErrAttackNavigatorInvalid, i, c)
		}
	}

	if len(doc.LegendItems) == 0 {
		return fmt.Errorf("%w: legendItems must be non-empty", ErrAttackNavigatorInvalid)
	}
	for i, item := range doc.LegendItems {
		if strings.TrimSpace(item.Label) == "" || !isValidHexColor(item.Color) {
			return fmt.Errorf("%w: legendItems[%d] invalid (%q / %q)", ErrAttackNavigatorInvalid, i, item.Label, item.Color)
		}
	}

	if !isValidHexColor(doc.TacticRowBackground) {
		return fmt.Errorf("%w: tacticRowBackground=%q is not valid #rrggbb", ErrAttackNavigatorInvalid, doc.TacticRowBackground)
	}

	if doc.Techniques == nil {
		return fmt.Errorf("%w: techniques must not be null", ErrAttackNavigatorInvalid)
	}
	if len(doc.Techniques) > len(mitreCatalog) {
		return fmt.Errorf("%w: techniques len=%d exceeds frozen catalog size %d", ErrAttackNavigatorInvalid, len(doc.Techniques), len(mitreCatalog))
	}

	prevID := ""
	for i, tech := range doc.Techniques {
		spec, known := mitreByID[tech.TechniqueID]
		if !known {
			return fmt.Errorf("%w: techniques[%d].techniqueID=%q not in frozen 14-technique catalog", ErrAttackNavigatorInvalid, i, tech.TechniqueID)
		}
		if prevID != "" && tech.TechniqueID <= prevID {
			return fmt.Errorf("%w: techniques[%d].techniqueID=%q violates strict ascending unique order after %q", ErrAttackNavigatorInvalid, i, tech.TechniqueID, prevID)
		}
		prevID = tech.TechniqueID

		wantTactic := mitreTacticToNavigatorKebab[spec.tactic]
		if !isValidNavigatorTactic(tech.Tactic) || tech.Tactic != wantTactic {
			return fmt.Errorf("%w: techniques[%d].tactic=%q invalid for %s (want %q)", ErrAttackNavigatorInvalid, i, tech.Tactic, tech.TechniqueID, wantTactic)
		}
		if tech.Score < 1 || tech.Score > 100 {
			return fmt.Errorf("%w: techniques[%d].score=%d out of [1,100]", ErrAttackNavigatorInvalid, i, tech.Score)
		}
		if !isValidHexColor(tech.Color) {
			return fmt.Errorf("%w: techniques[%d].color=%q is not valid #rrggbb", ErrAttackNavigatorInvalid, i, tech.Color)
		}
		if !tech.Enabled {
			return fmt.Errorf("%w: techniques[%d].enabled must be true", ErrAttackNavigatorInvalid, i)
		}
		if tech.ShowSubtechniques {
			return fmt.Errorf("%w: techniques[%d].showSubtechniques must be false", ErrAttackNavigatorInvalid, i)
		}
		if len(tech.Comment) > maxAttackNavigatorCommentBytes {
			return fmt.Errorf("%w: techniques[%d].comment len=%d exceeds %d bytes", ErrAttackNavigatorInvalid, i, len(tech.Comment), maxAttackNavigatorCommentBytes)
		}
		if tech.Metadata == nil {
			return fmt.Errorf("%w: techniques[%d].metadata must not be null", ErrAttackNavigatorInvalid, i)
		}
		for mi, m := range tech.Metadata {
			if strings.TrimSpace(m.Name) == "" {
				return fmt.Errorf("%w: techniques[%d].metadata[%d].name must be non-empty", ErrAttackNavigatorInvalid, i, mi)
			}
		}
	}

	if doc.Metadata == nil {
		return fmt.Errorf("%w: metadata must not be null", ErrAttackNavigatorInvalid)
	}
	topMeta := make(map[string]string, len(doc.Metadata))
	for i, m := range doc.Metadata {
		if strings.TrimSpace(m.Name) == "" {
			return fmt.Errorf("%w: metadata[%d].name must be non-empty", ErrAttackNavigatorInvalid, i)
		}
		if _, dup := topMeta[m.Name]; dup {
			return fmt.Errorf("%w: duplicate top-level metadata key %q", ErrAttackNavigatorInvalid, m.Name)
		}
		topMeta[m.Name] = m.Value
	}
	if topMeta["schema_version"] != AttackNavigatorSchemaVersion {
		return fmt.Errorf("%w: metadata.schema_version=%q, want %q", ErrAttackNavigatorInvalid, topMeta["schema_version"], AttackNavigatorSchemaVersion)
	}
	if strings.TrimSpace(topMeta["ouroboros_version"]) == "" {
		return fmt.Errorf("%w: metadata.ouroboros_version must be non-empty", ErrAttackNavigatorInvalid)
	}
	if src := topMeta["source"]; src != attackNavigatorSourceOffline && src != attackNavigatorSourceLive {
		return fmt.Errorf("%w: metadata.source=%q invalid", ErrAttackNavigatorInvalid, src)
	}
	if !isValidUTCTimestamp(topMeta["generated_at"]) {
		return fmt.Errorf("%w: metadata.generated_at=%q invalid UTC timestamp", ErrAttackNavigatorInvalid, topMeta["generated_at"])
	}
	wantCovered := strconv.Itoa(len(doc.Techniques)) + "/" + strconv.Itoa(len(mitreCatalog))
	if topMeta["techniques_covered"] != wantCovered {
		return fmt.Errorf("%w: metadata.techniques_covered=%q, want %q", ErrAttackNavigatorInvalid, topMeta["techniques_covered"], wantCovered)
	}

	if doc.Links == nil {
		return fmt.Errorf("%w: links must not be null", ErrAttackNavigatorInvalid)
	}
	for i, ln := range doc.Links {
		if strings.TrimSpace(ln.Label) == "" || strings.TrimSpace(ln.URL) == "" {
			return fmt.Errorf("%w: links[%d] must have non-empty label and url", ErrAttackNavigatorInvalid, i)
		}
	}

	return nil
}

func validateNavigatorRawTree(rootObj map[string]any) error {
	if err := rejectControlBytesInJSON(rootObj); err != nil {
		return err
	}
	for _, key := range []string{"techniques", "legendItems", "metadata", "links"} {
		val, exists := rootObj[key]
		if !exists || val == nil {
			return fmt.Errorf("%w: required array field %q missing or null", ErrAttackNavigatorInvalid, key)
		}
		if _, isArr := val.([]any); !isArr {
			return fmt.Errorf("%w: field %q must be a JSON array", ErrAttackNavigatorInvalid, key)
		}
	}

	filtersObj, ok := rootObj["filters"].(map[string]any)
	if !ok {
		return fmt.Errorf("%w: filters must be a JSON object", ErrAttackNavigatorInvalid)
	}
	if plats, ok := filtersObj["platforms"].([]any); !ok || len(plats) == 0 {
		return fmt.Errorf("%w: filters.platforms must be a non-empty JSON array", ErrAttackNavigatorInvalid)
	}

	gradObj, ok := rootObj["gradient"].(map[string]any)
	if !ok {
		return fmt.Errorf("%w: gradient must be a JSON object", ErrAttackNavigatorInvalid)
	}
	if cols, ok := gradObj["colors"].([]any); !ok || len(cols) == 0 {
		return fmt.Errorf("%w: gradient.colors must be a non-empty JSON array", ErrAttackNavigatorInvalid)
	}

	techArr := rootObj["techniques"].([]any)
	for i, rawTech := range techArr {
		tObj, ok := rawTech.(map[string]any)
		if !ok {
			return fmt.Errorf("%w: techniques[%d] must be a JSON object", ErrAttackNavigatorInvalid, i)
		}
		metaVal, exists := tObj["metadata"]
		if !exists || metaVal == nil {
			return fmt.Errorf("%w: techniques[%d].metadata missing or null", ErrAttackNavigatorInvalid, i)
		}
		if _, isArr := metaVal.([]any); !isArr {
			return fmt.Errorf("%w: techniques[%d].metadata must be a JSON array", ErrAttackNavigatorInvalid, i)
		}
		if _, isBool := tObj["enabled"].(bool); !isBool {
			return fmt.Errorf("%w: techniques[%d].enabled must be a boolean", ErrAttackNavigatorInvalid, i)
		}
		if _, isBool := tObj["showSubtechniques"].(bool); !isBool {
			return fmt.Errorf("%w: techniques[%d].showSubtechniques must be a boolean", ErrAttackNavigatorInvalid, i)
		}
	}

	return nil
}

func rejectControlBytesInJSON(v any) error {
	switch node := v.(type) {
	case string:
		if hasASCIIControlBytes(node) {
			return fmt.Errorf("%w: string contains NUL or ASCII control byte", ErrAttackNavigatorInvalid)
		}
	case map[string]any:
		for k, val := range node {
			if hasASCIIControlBytes(k) {
				return fmt.Errorf("%w: key contains NUL or ASCII control byte", ErrAttackNavigatorInvalid)
			}
			if err := rejectControlBytesInJSON(val); err != nil {
				return err
			}
		}
	case []any:
		for _, elem := range node {
			if err := rejectControlBytesInJSON(elem); err != nil {
				return err
			}
		}
	}
	return nil
}

func accumulateCampaignTimelineForNavigator(
	c CampaignReport,
	ensureAcc func(string) *navTechAccum,
	updateAccTimes func(*navTechAccum, string, string),
	skipTech map[string]bool,
) {
	seenInTimeline := make(map[string]bool, len(c.MITRETechniques))
	for _, te := range c.Timeline {
		if len(te.Techniques) == 0 {
			continue
		}
		derivedInds := deriveNavigatorIndicatorsFromEntry(te)
		for _, tid := range te.Techniques {
			if skipTech[tid] {
				continue
			}
			a := ensureAcc(tid)
			if a == nil {
				continue
			}
			seenInTimeline[tid] = true
			a.hits++
			if cleanCID := sanitizeSARIFText(c.CampaignID, maxFieldLen); cleanCID != "" {
				a.campaigns[cleanCID] = true
			}
			if ind := derivedInds[tid]; ind != "" {
				if cleanInd := sanitizeNavigatorIndicator(ind); cleanInd != "" {
					a.indicators[cleanInd] = true
				}
			} else if fb := fallbackNavigatorIndicatorFromEntry(te); fb != "" {
				if cleanInd := sanitizeNavigatorIndicator(fb); cleanInd != "" {
					a.indicators[cleanInd] = true
				}
			}
			updateAccTimes(a, te.At, te.At)
		}
	}

	for _, tid := range c.MITRETechniques {
		if skipTech[tid] || seenInTimeline[tid] {
			continue
		}
		a := ensureAcc(tid)
		if a == nil {
			continue
		}
		a.hits++
		if cleanCID := sanitizeSARIFText(c.CampaignID, maxFieldLen); cleanCID != "" {
			a.campaigns[cleanCID] = true
		}
		updateAccTimes(a, c.FirstSeen, c.LastSeen)
	}
}

func deriveNavigatorIndicatorsFromEntry(te TimelineEntry) map[string]string {
	rec := normalizedRecord{
		kind:        te.Kind,
		method:      strings.ToUpper(te.Method),
		path:        te.Path,
		routeKind:   te.RouteKind,
		rule:        te.Rule,
		tokenAction: te.TokenAction,
		summary:     te.Summary,
	}
	hits := matchMITRE(rec)
	if len(hits) == 0 {
		return nil
	}
	out := make(map[string]string, len(hits))
	for _, h := range hits {
		if h.indicator != "" {
			out[h.id] = h.indicator
		}
	}
	return out
}

func fallbackNavigatorIndicatorFromEntry(te TimelineEntry) string {
	if rk := strings.ToLower(strings.TrimSpace(te.RouteKind)); rk != "" {
		return "route:" + rk
	}
	if r := strings.ToLower(strings.TrimSpace(te.Rule)); r != "" {
		return "rule:" + r
	}
	if lp := stripQueryLower(te.Path); lp != "" {
		return "path:" + lp
	}
	if p := strings.ToLower(strings.TrimSpace(te.Protocol)); p != "" {
		return "protocol:" + p
	}
	return ""
}

func computeAttackNavigatorScore(tactic string, hits, campaigns int) int {
	base := navigatorTacticBaseScore[tactic]
	hitBonus := 0
	if hits > 1 {
		if hits >= 6 {
			hitBonus = 15
		} else {
			hitBonus = (hits - 1) * 3
		}
	}
	campBonus := 0
	if campaigns > 1 {
		if campaigns >= 3 {
			campBonus = 10
		} else {
			campBonus = (campaigns - 1) * 5
		}
	}
	score := base + hitBonus + campBonus
	if score < 1 {
		return 1
	}
	if score > 100 {
		return 100
	}
	return score
}

func attackNavigatorScoreBand(score int) (color, band string) {
	switch {
	case score >= 80:
		return "#d73027", "critical"
	case score >= 60:
		return "#fc8d59", "high"
	case score >= 35:
		return "#fee08b", "medium"
	default:
		return "#91cf60", "low"
	}
}

func buildAttackNavigatorComment(hits, campaigns int, topIndicators []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Observed %d hit(s) across %d campaign(s)", hits, campaigns)
	if len(topIndicators) > 0 {
		b.WriteString("; indicators: ")
		b.WriteString(strings.Join(topIndicators, ", "))
	}
	return truncateNavigatorUTF8(sanitizeSARIFText(b.String(), maxAttackNavigatorCommentBytes), maxAttackNavigatorCommentBytes)
}

func buildAttackNavigatorDescription(filter string, campaignsTotal, coveredCount, totalHits int, source, genAt string) string {
	var raw string
	if filter != "" {
		safeFilter := redactNavigatorText(filter)
		raw = fmt.Sprintf(
			"Ouroboros active-defense ATT&CK Enterprise v15.1 coverage for campaign %s (%d/%d techniques, %d total hits across %d campaigns; source=%s; generated_at=%s).",
			safeFilter, coveredCount, len(mitreCatalog), totalHits, campaignsTotal, source, genAt,
		)
	} else {
		raw = fmt.Sprintf(
			"Ouroboros active-defense ATT&CK Enterprise v15.1 coverage (%d/%d techniques, %d total hits across %d campaigns; source=%s; generated_at=%s).",
			coveredCount, len(mitreCatalog), totalHits, campaignsTotal, source, genAt,
		)
	}
	return truncateNavigatorUTF8(sanitizeSARIFText(raw, maxAttackNavigatorDescBytes), maxAttackNavigatorDescBytes)
}

func sanitizeNavigatorIndicator(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if qIdx := strings.IndexByte(s, '?'); qIdx >= 0 {
		s = s[:qIdx+1] + redactQuerySecrets(s[qIdx+1:])
	}
	s = redactNavigatorText(s)
	return sanitizeSARIFText(s, maxAttackNavigatorIndicatorLen)
}

func redactNavigatorText(s string) string {
	if s == "" {
		return ""
	}
	s = redactSensitiveText(s)
	var out strings.Builder
	i := 0
	changed := false
	for i < len(s) {
		matched := false
		if i == 0 || !isIdentChar(s[i-1]) {
			for _, m := range navigatorExtraSecretMarkers {
				if hasASCIIPrefixFold(s[i:], m.prefix) {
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

func parseNavigatorTime(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return clampTime(t)
		}
	}
	return time.Time{}
}

func isValidNavigatorTactic(tactic string) bool {
	_, ok := navigatorTacticBaseScore[tactic]
	return ok
}

func isValidHexColor(s string) bool {
	return len(s) == 7 && s[0] == '#' && isHexLower(s[1:])
}

func truncateNavigatorUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes || maxBytes <= 0 {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strings.TrimSpace(s[:cut])
}
