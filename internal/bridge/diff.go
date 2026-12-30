package bridge

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// FindingChange describes a semantic difference on a finding present in both defense plans.
type FindingChange struct {
	FindingID string   `json:"finding_id"`
	Changes   []string `json:"changes"`
}

// ArtifactChange records SHA-256 digest drift for one emitted defense artifact.
type ArtifactChange struct {
	Name      string `json:"name"`
	OldSHA256 string `json:"old_sha256,omitempty"`
	NewSHA256 string `json:"new_sha256,omitempty"`
}

// DiffReport summarizes semantic differences between two defense-plan.json artifacts.
type DiffReport struct {
	OldPath             string           `json:"old_path"`
	NewPath             string           `json:"new_path"`
	OldRunID            string           `json:"old_run_id"`
	NewRunID            string           `json:"new_run_id"`
	HasChanges          bool             `json:"has_changes"`
	FindingsAdded       []string         `json:"findings_added,omitempty"`
	FindingsRemoved     []string         `json:"findings_removed,omitempty"`
	FindingsChanged     []FindingChange  `json:"findings_changed,omitempty"`
	QuarantinedAdded    []string         `json:"quarantined_added,omitempty"`
	QuarantinedRemoved  []string         `json:"quarantined_removed,omitempty"`
	ChokePointsAdded    []string         `json:"choke_points_added,omitempty"`
	ChokePointsRemoved  []string         `json:"choke_points_removed,omitempty"`
	OldMaxFlow          int              `json:"old_max_flow"`
	NewMaxFlow          int              `json:"new_max_flow"`
	MitigationsAdded    []string         `json:"mitigations_added,omitempty"`
	MitigationsRemoved  []string         `json:"mitigations_removed,omitempty"`
	ArtifactChanges     []ArtifactChange `json:"artifact_changes,omitempty"`
}

// DiffPlans compares two defense-plan.json files or compiled output directories.
func DiffPlans(oldPath, newPath string) (*DiffReport, error) {
	resolvedOld, oldPlan, err := loadDefensePlan(oldPath)
	if err != nil {
		return nil, fmt.Errorf("load old plan %q: %w", oldPath, err)
	}
	resolvedNew, newPlan, err := loadDefensePlan(newPath)
	if err != nil {
		return nil, fmt.Errorf("load new plan %q: %w", newPath, err)
	}

	rep := &DiffReport{
		OldPath:    resolvedOld,
		NewPath:    resolvedNew,
		OldRunID:   oldPlan.RunID,
		NewRunID:   newPlan.RunID,
		OldMaxFlow: oldPlan.MinCut.MaxFlow,
		NewMaxFlow: newPlan.MinCut.MaxFlow,
	}

	// Compare active findings.
	oldFindings := indexFindings(oldPlan.UAFG.Findings)
	newFindings := indexFindings(newPlan.UAFG.Findings)
	for _, id := range sortedKeys(newFindings) {
		if _, ok := oldFindings[id]; !ok {
			rep.FindingsAdded = append(rep.FindingsAdded, id)
		}
	}
	for _, id := range sortedKeys(oldFindings) {
		if _, ok := newFindings[id]; !ok {
			rep.FindingsRemoved = append(rep.FindingsRemoved, id)
			continue
		}
		if diffs := compareFinding(oldFindings[id], newFindings[id]); len(diffs) > 0 {
			rep.FindingsChanged = append(rep.FindingsChanged, FindingChange{
				FindingID: id,
				Changes:   diffs,
			})
		}
	}

	// Compare quarantined findings.
	oldQ := indexFindings(oldPlan.UAFG.Quarantined)
	newQ := indexFindings(newPlan.UAFG.Quarantined)
	for _, id := range sortedKeys(newQ) {
		if _, ok := oldQ[id]; !ok {
			rep.QuarantinedAdded = append(rep.QuarantinedAdded, id)
		}
	}
	for _, id := range sortedKeys(oldQ) {
		if _, ok := newQ[id]; !ok {
			rep.QuarantinedRemoved = append(rep.QuarantinedRemoved, id)
		}
	}

	// Compare min-cut choke points.
	oldCP := indexChokePoints(oldPlan.MinCut.ChokePoints)
	newCP := indexChokePoints(newPlan.MinCut.ChokePoints)
	for _, id := range sortedKeys(newCP) {
		if _, ok := oldCP[id]; !ok {
			rep.ChokePointsAdded = append(rep.ChokePointsAdded, id)
		}
	}
	for _, id := range sortedKeys(oldCP) {
		if _, ok := newCP[id]; !ok {
			rep.ChokePointsRemoved = append(rep.ChokePointsRemoved, id)
		}
	}

	// Compare mitigations.
	oldMit := indexMitigations(oldPlan.UAFG.Mitigations)
	newMit := indexMitigations(newPlan.UAFG.Mitigations)
	for _, key := range sortedKeys(newMit) {
		if _, ok := oldMit[key]; !ok {
			rep.MitigationsAdded = append(rep.MitigationsAdded, key)
		}
	}
	for _, key := range sortedKeys(oldMit) {
		if _, ok := newMit[key]; !ok {
			rep.MitigationsRemoved = append(rep.MitigationsRemoved, key)
		}
	}

	// Compare artifact SHA-256 checksums.
	artKeys := make(map[string]bool)
	for k := range oldPlan.Artifacts {
		artKeys[k] = true
	}
	for k := range newPlan.Artifacts {
		artKeys[k] = true
	}
	for _, name := range sortedKeys(artKeys) {
		o := oldPlan.Artifacts[name]
		n := newPlan.Artifacts[name]
		if o != n {
			rep.ArtifactChanges = append(rep.ArtifactChanges, ArtifactChange{
				Name:      name,
				OldSHA256: o,
				NewSHA256: n,
			})
		}
	}

	rep.HasChanges = len(rep.FindingsAdded) > 0 ||
		len(rep.FindingsRemoved) > 0 ||
		len(rep.FindingsChanged) > 0 ||
		len(rep.QuarantinedAdded) > 0 ||
		len(rep.QuarantinedRemoved) > 0 ||
		len(rep.ChokePointsAdded) > 0 ||
		len(rep.ChokePointsRemoved) > 0 ||
		rep.OldMaxFlow != rep.NewMaxFlow ||
		len(rep.MitigationsAdded) > 0 ||
		len(rep.MitigationsRemoved) > 0 ||
		len(rep.ArtifactChanges) > 0

	return rep, nil
}

// FormatText returns a concise, deterministic human-readable diff summary.
func (r *DiffReport) FormatText() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Defense Plan Diff: %s (%s) -> %s (%s)\n", r.OldRunID, r.OldPath, r.NewRunID, r.NewPath)
	if !r.HasChanges {
		b.WriteString("No semantic or artifact changes detected.\n")
		return b.String()
	}
	if len(r.FindingsAdded) > 0 {
		fmt.Fprintf(&b, "+ Findings added: %s\n", strings.Join(r.FindingsAdded, ", "))
	}
	if len(r.FindingsRemoved) > 0 {
		fmt.Fprintf(&b, "- Findings removed: %s\n", strings.Join(r.FindingsRemoved, ", "))
	}
	for _, ch := range r.FindingsChanged {
		fmt.Fprintf(&b, "~ Finding %s changed: %s\n", ch.FindingID, strings.Join(ch.Changes, "; "))
	}
	if len(r.QuarantinedAdded) > 0 {
		fmt.Fprintf(&b, "+ Quarantined added: %s\n", strings.Join(r.QuarantinedAdded, ", "))
	}
	if len(r.QuarantinedRemoved) > 0 {
		fmt.Fprintf(&b, "- Quarantined removed: %s\n", strings.Join(r.QuarantinedRemoved, ", "))
	}
	if r.OldMaxFlow != r.NewMaxFlow || len(r.ChokePointsAdded) > 0 || len(r.ChokePointsRemoved) > 0 {
		fmt.Fprintf(&b, "~ Min-Cut max_flow: %d -> %d (added=%v removed=%v)\n",
			r.OldMaxFlow, r.NewMaxFlow, r.ChokePointsAdded, r.ChokePointsRemoved)
	}
	if len(r.MitigationsAdded) > 0 {
		fmt.Fprintf(&b, "+ Mitigations added: %s\n", strings.Join(r.MitigationsAdded, ", "))
	}
	if len(r.MitigationsRemoved) > 0 {
		fmt.Fprintf(&b, "- Mitigations removed: %s\n", strings.Join(r.MitigationsRemoved, ", "))
	}
	for _, a := range r.ArtifactChanges {
		fmt.Fprintf(&b, "~ Artifact %s digest changed (%s -> %s)\n", a.Name, shortHex(a.OldSHA256), shortHex(a.NewSHA256))
	}
	return b.String()
}

func loadDefensePlan(path string) (string, *DefensePlan, error) {
	resolved := strings.TrimSpace(path)
	if resolved == "" {
		return "", nil, fmt.Errorf("plan path is empty")
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", nil, err
	}
	if info.IsDir() {
		resolved = filepath.Join(resolved, "defense-plan.json")
	}
	b, err := readBoundedFile(resolved, MaxIngestBytes)
	if err != nil {
		return "", nil, err
	}
	var plan DefensePlan
	if err := json.Unmarshal(b, &plan); err != nil {
		return "", nil, fmt.Errorf("parse defense-plan.json: %w", err)
	}
	return resolved, &plan, nil
}

func indexFindings(list []Finding) map[string]Finding {
	m := make(map[string]Finding, len(list))
	for _, f := range list {
		m[f.ID] = f
	}
	return m
}

func indexChokePoints(list []ChokePoint) map[string]ChokePoint {
	m := make(map[string]ChokePoint, len(list))
	for _, c := range list {
		m[c.EdgeID] = c
	}
	return m
}

func indexMitigations(list []MitigationAction) map[string]MitigationAction {
	m := make(map[string]MitigationAction, len(list))
	for _, item := range list {
		key := fmt.Sprintf("%s:%s:%s", item.FindingID, item.ActionClass, item.RoutePath)
		m[key] = item
	}
	return m
}

func compareFinding(a, b Finding) []string {
	var diffs []string
	if a.Disposition != b.Disposition {
		diffs = append(diffs, fmt.Sprintf("disposition %s->%s", a.Disposition, b.Disposition))
	}
	if a.ActionClass != b.ActionClass {
		diffs = append(diffs, fmt.Sprintf("action_class %s->%s", a.ActionClass, b.ActionClass))
	}
	if a.RoutePath != b.RoutePath {
		diffs = append(diffs, fmt.Sprintf("route_path %s->%s", a.RoutePath, b.RoutePath))
	}
	if a.Severity != b.Severity {
		diffs = append(diffs, fmt.Sprintf("severity %s->%s", a.Severity, b.Severity))
	}
	if a.Wave != b.Wave {
		diffs = append(diffs, fmt.Sprintf("wave %s->%s", a.Wave, b.Wave))
	}
	if a.Param != b.Param {
		diffs = append(diffs, fmt.Sprintf("param %s->%s", a.Param, b.Param))
	}
	slices.Sort(diffs)
	return diffs
}

func shortHex(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	if h == "" {
		return "<none>"
	}
	return h
}

// WriteRetireGovernance generates or non-destructively merges a Zhuying
// governance.json file at outPath marking all rep.FindingsRemoved entries as
// "fixed" with retirement metadata. Existing top-level keys and per-item custom
// fields (such as owner, checkedVerificationIds, ouroborosTelemetry) are
// preserved verbatim; existing symlink targets are rejected and writes are
// atomic (0644).
func WriteRetireGovernance(rep *DiffReport, outPath string, now time.Time) (int, error) {
	if rep == nil {
		return 0, errors.New("diff report is nil")
	}
	dest := strings.TrimSpace(outPath)
	if dest == "" {
		return 0, errors.New("retire governance output path is required")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	ts := now.Format(time.RFC3339)

	var govDoc map[string]any
	info, err := os.Lstat(dest)
	switch {
	case err == nil:
		if info.Mode()&os.ModeSymlink != 0 {
			return 0, fmt.Errorf("governance path %q must not be a symlink", dest)
		}
		if !info.Mode().IsRegular() {
			return 0, fmt.Errorf("governance path %q must be a regular file", dest)
		}
		raw, rerr := readNoSymlinkFileBounded(dest, MaxIngestBytes)
		if rerr != nil {
			return 0, fmt.Errorf("read existing governance %q: %w", dest, rerr)
		}
		if !utf8.Valid(raw) {
			return 0, fmt.Errorf("existing governance %q is not valid UTF-8", dest)
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			return 0, fmt.Errorf("existing governance %q must be a JSON object", dest)
		}
		if uerr := json.Unmarshal(trimmed, &govDoc); uerr != nil {
			return 0, fmt.Errorf("parse existing governance %q: %w", dest, uerr)
		}
		if govDoc == nil {
			return 0, fmt.Errorf("existing governance %q decoded to null", dest)
		}
	case errors.Is(err, os.ErrNotExist):
		if dir := filepath.Dir(dest); dir != "" && dir != "." {
			if merr := os.MkdirAll(dir, 0755); merr != nil {
				return 0, fmt.Errorf("create governance output directory %q: %w", dir, merr)
			}
		}
		govDoc = map[string]any{
			"items": map[string]any{},
		}
	default:
		return 0, fmt.Errorf("stat governance path %q: %w", dest, err)
	}

	var itemsMap map[string]any
	if existingItems, exists := govDoc["items"]; !exists || existingItems == nil {
		itemsMap = make(map[string]any)
		govDoc["items"] = itemsMap
	} else {
		m, ok := existingItems.(map[string]any)
		if !ok {
			return 0, fmt.Errorf("existing governance %q field \"items\" must be a JSON object", dest)
		}
		itemsMap = m
	}

	removed := dedupStrings(rep.FindingsRemoved)
	slices.Sort(removed)
	retiredIDs := make([]string, 0, len(removed))
	reason := fmt.Sprintf("resolved between defense plans %s -> %s",
		firstNonEmpty(strings.TrimSpace(rep.OldRunID), "old"),
		firstNonEmpty(strings.TrimSpace(rep.NewRunID), "new"))

	for _, id := range removed {
		retiredIDs = append(retiredIDs, id)
		entry, ok := itemsMap[id].(map[string]any)
		if !ok || entry == nil {
			entry = map[string]any{
				"checkedVerificationIds": []string{},
			}
			itemsMap[id] = entry
		}
		entry["status"] = "fixed"
		entry["retiredAt"] = ts
		entry["retiredReason"] = reason
		entry["updatedAt"] = ts
		rc, _ := entry["reviewConclusion"].(string)
		if strings.TrimSpace(rc) == "" || strings.EqualFold(strings.TrimSpace(rc), "pending") {
			entry["reviewConclusion"] = "fixed"
		}
	}

	govDoc["updatedAt"] = ts
	govDoc["autoRetire"] = map[string]any{
		"generatedAt":       ts,
		"oldRunId":          rep.OldRunID,
		"newRunId":          rep.NewRunID,
		"retiredFindingIds": retiredIDs,
	}

	data, err := marshalJSONPretty(govDoc)
	if err != nil {
		return 0, fmt.Errorf("marshal retire governance JSON: %w", err)
	}
	if err := atomicWriteFile(dest, data, 0644); err != nil {
		return 0, fmt.Errorf("write retire governance %q: %w", dest, err)
	}
	return len(retiredIDs), nil
}
