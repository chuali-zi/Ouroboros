package forge

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// FieldChange records a before/after scalar metadata change between two scenarios.
type FieldChange struct {
	Field string `json:"field"`
	Old   string `json:"old"`
	New   string `json:"new"`
}

// ServiceChange describes field-level modifications on a service present in both scenarios.
type ServiceChange struct {
	Slug    string   `json:"slug"`
	Changes []string `json:"changes"`
}

// LureChange describes field-level modifications on a custom lure present in both scenarios.
type LureChange struct {
	Path    string   `json:"path"`
	Changes []string `json:"changes"`
}

// ScenarioDiffReport summarizes semantic differences between two validated
// Ouroboros scenario.json profiles.
type ScenarioDiffReport struct {
	OldPath         string          `json:"old_path,omitempty"`
	NewPath         string          `json:"new_path,omitempty"`
	OldWorldID      string          `json:"old_world_id"`
	NewWorldID      string          `json:"new_world_id"`
	OldBytes        int             `json:"old_bytes"`
	NewBytes        int             `json:"new_bytes"`
	BytesDelta      int             `json:"bytes_delta"`
	HasChanges      bool            `json:"has_changes"`
	MetadataChanges []FieldChange   `json:"metadata_changes,omitempty"`
	ServicesAdded   []string        `json:"services_added,omitempty"`
	ServicesRemoved []string        `json:"services_removed,omitempty"`
	ServicesChanged []ServiceChange `json:"services_changed,omitempty"`
	LuresAdded      []string        `json:"lures_added,omitempty"`
	LuresRemoved    []string        `json:"lures_removed,omitempty"`
	LuresChanged    []LureChange    `json:"lures_changed,omitempty"`
	HostsAdded      []string        `json:"hosts_added,omitempty"`
	HostsRemoved    []string        `json:"hosts_removed,omitempty"`
}

// DiffScenarioFiles loads two regular, non-symlink scenario.json files within
// scene.MaxConfigBytes (32 KiB), validates both via scene.Compile, and returns
// a deterministic semantic diff report.
func DiffScenarioFiles(oldPath, newPath string) (*ScenarioDiffReport, error) {
	oldClean := strings.TrimSpace(oldPath)
	newClean := strings.TrimSpace(newPath)
	if oldClean == "" || newClean == "" {
		return nil, errors.New("both old and new scenario paths are required")
	}

	oldRaw, err := readScenarioFileNoSymlink(oldClean)
	if err != nil {
		return nil, fmt.Errorf("read old scenario %q: %w", oldClean, err)
	}
	newRaw, err := readScenarioFileNoSymlink(newClean)
	if err != nil {
		return nil, fmt.Errorf("read new scenario %q: %w", newClean, err)
	}

	rep, err := DiffScenarios(oldRaw, newRaw)
	if err != nil {
		return nil, err
	}
	rep.OldPath = oldClean
	rep.NewPath = newClean
	return rep, nil
}

// DiffScenarios compiles two raw scenario JSON payloads via scene.Compile and
// produces a deterministic semantic diff report.
func DiffScenarios(oldRaw, newRaw []byte) (*ScenarioDiffReport, error) {
	if len(oldRaw) == 0 {
		return nil, errors.New("old scenario is empty")
	}
	if len(oldRaw) > scene.MaxConfigBytes {
		return nil, fmt.Errorf("old scenario size %d exceeds %d byte limit", len(oldRaw), scene.MaxConfigBytes)
	}
	if !utf8.Valid(oldRaw) {
		return nil, errors.New("old scenario is not valid UTF-8")
	}
	if len(newRaw) == 0 {
		return nil, errors.New("new scenario is empty")
	}
	if len(newRaw) > scene.MaxConfigBytes {
		return nil, fmt.Errorf("new scenario size %d exceeds %d byte limit", len(newRaw), scene.MaxConfigBytes)
	}
	if !utf8.Valid(newRaw) {
		return nil, errors.New("new scenario is not valid UTF-8")
	}

	oldWorld, err := scene.Compile(oldRaw)
	if err != nil {
		return nil, fmt.Errorf("compile old scenario: %w", err)
	}
	newWorld, err := scene.Compile(newRaw)
	if err != nil {
		return nil, fmt.Errorf("compile new scenario: %w", err)
	}

	rep := &ScenarioDiffReport{
		OldWorldID: oldWorld.ID(),
		NewWorldID: newWorld.ID(),
		OldBytes:   len(oldRaw),
		NewBytes:   len(newRaw),
		BytesDelta: len(newRaw) - len(oldRaw),
	}

	// 1. Metadata, brand, prefix, and runtime parameter changes.
	addField := func(name, oldVal, newVal string) {
		if oldVal != newVal {
			rep.MetadataChanges = append(rep.MetadataChanges, FieldChange{
				Field: name,
				Old:   oldVal,
				New:   newVal,
			})
		}
	}
	addField("version", oldWorld.Version(), newWorld.Version())
	addField("product", oldWorld.Product(), newWorld.Product())
	addField("org", oldWorld.Org(), newWorld.Org())
	addField("domain", oldWorld.Domain(), newWorld.Domain())
	addField("server_header", oldWorld.ServerHeader(), newWorld.ServerHeader())
	addField("token_prefix", oldWorld.TokenPrefix(), newWorld.TokenPrefix())
	addField("cookie_name", oldWorld.CookieName(), newWorld.CookieName())
	addField("seed", strconv.FormatUint(uint64(oldWorld.Seed()), 10), strconv.FormatUint(uint64(newWorld.Seed()), 10))
	addField("deep_loop_depth", strconv.Itoa(oldWorld.DeepLoopDepth()), strconv.Itoa(newWorld.DeepLoopDepth()))
	addField("org_mesh_enabled", strconv.FormatBool(oldWorld.OrgMeshEnabled()), strconv.FormatBool(newWorld.OrgMeshEnabled()))
	addField("regions", strings.Join(oldWorld.Regions(), ","), strings.Join(newWorld.Regions(), ","))
	addField("tiers", strings.Join(oldWorld.Tiers(), ","), strings.Join(newWorld.Tiers(), ","))
	addField("lure_accounts", formatLureAccounts(oldWorld.LureAccounts()), formatLureAccounts(newWorld.LureAccounts()))

	// 2. Services added / removed / changed.
	oldSvcs := indexServices(oldWorld.Services())
	newSvcs := indexServices(newWorld.Services())
	for _, slug := range sortedStringMapKeys(newSvcs) {
		if _, ok := oldSvcs[slug]; !ok {
			rep.ServicesAdded = append(rep.ServicesAdded, slug)
		}
	}
	for _, slug := range sortedStringMapKeys(oldSvcs) {
		newSvc, ok := newSvcs[slug]
		if !ok {
			rep.ServicesRemoved = append(rep.ServicesRemoved, slug)
			continue
		}
		if diffs := compareService(oldSvcs[slug], newSvc); len(diffs) > 0 {
			rep.ServicesChanged = append(rep.ServicesChanged, ServiceChange{
				Slug:    slug,
				Changes: diffs,
			})
		}
	}

	// 3. Custom lures added / removed / changed.
	oldLures := indexCustomLures(oldWorld.CustomLures())
	newLures := indexCustomLures(newWorld.CustomLures())
	for _, p := range sortedStringMapKeys(newLures) {
		if _, ok := oldLures[p]; !ok {
			rep.LuresAdded = append(rep.LuresAdded, p)
		}
	}
	for _, p := range sortedStringMapKeys(oldLures) {
		newLure, ok := newLures[p]
		if !ok {
			rep.LuresRemoved = append(rep.LuresRemoved, p)
			continue
		}
		if diffs := compareCustomLure(oldLures[p], newLure); len(diffs) > 0 {
			rep.LuresChanged = append(rep.LuresChanged, LureChange{
				Path:    p,
				Changes: diffs,
			})
		}
	}

	// 4. OrgMesh hosts added / removed.
	oldHosts := makeSet(oldWorld.MeshHosts())
	newHosts := makeSet(newWorld.MeshHosts())
	for _, h := range sortedStringMapKeys(newHosts) {
		if !oldHosts[h] {
			rep.HostsAdded = append(rep.HostsAdded, h)
		}
	}
	for _, h := range sortedStringMapKeys(oldHosts) {
		if !newHosts[h] {
			rep.HostsRemoved = append(rep.HostsRemoved, h)
		}
	}

	rep.HasChanges = len(rep.MetadataChanges) > 0 ||
		len(rep.ServicesAdded) > 0 ||
		len(rep.ServicesRemoved) > 0 ||
		len(rep.ServicesChanged) > 0 ||
		len(rep.LuresAdded) > 0 ||
		len(rep.LuresRemoved) > 0 ||
		len(rep.LuresChanged) > 0 ||
		len(rep.HostsAdded) > 0 ||
		len(rep.HostsRemoved) > 0

	return rep, nil
}

// FormatText returns a concise, deterministic human-readable diff summary.
func (r *ScenarioDiffReport) FormatText() string {
	var b strings.Builder
	deltaSign := ""
	if r.BytesDelta > 0 {
		deltaSign = "+"
	}
	if r.OldPath != "" && r.NewPath != "" {
		fmt.Fprintf(&b, "Scenario Diff: %s (%s, %dB) -> %s (%s, %dB, delta %s%dB)\n",
			r.OldWorldID, r.OldPath, r.OldBytes, r.NewWorldID, r.NewPath, r.NewBytes, deltaSign, r.BytesDelta)
	} else {
		fmt.Fprintf(&b, "Scenario Diff: %s (%dB) -> %s (%dB, delta %s%dB)\n",
			r.OldWorldID, r.OldBytes, r.NewWorldID, r.NewBytes, deltaSign, r.BytesDelta)
	}
	if !r.HasChanges {
		b.WriteString("No semantic changes detected.\n")
		return b.String()
	}
	for _, mc := range r.MetadataChanges {
		fmt.Fprintf(&b, "~ Metadata %s: %q -> %q\n", mc.Field, mc.Old, mc.New)
	}
	if len(r.ServicesAdded) > 0 {
		fmt.Fprintf(&b, "+ Services added (%d): %s\n", len(r.ServicesAdded), strings.Join(r.ServicesAdded, ", "))
	}
	if len(r.ServicesRemoved) > 0 {
		fmt.Fprintf(&b, "- Services removed (%d): %s\n", len(r.ServicesRemoved), strings.Join(r.ServicesRemoved, ", "))
	}
	for _, sc := range r.ServicesChanged {
		fmt.Fprintf(&b, "~ Service %s changed: %s\n", sc.Slug, strings.Join(sc.Changes, "; "))
	}
	if len(r.LuresAdded) > 0 {
		fmt.Fprintf(&b, "+ Custom lures added (%d): %s\n", len(r.LuresAdded), strings.Join(r.LuresAdded, ", "))
	}
	if len(r.LuresRemoved) > 0 {
		fmt.Fprintf(&b, "- Custom lures removed (%d): %s\n", len(r.LuresRemoved), strings.Join(r.LuresRemoved, ", "))
	}
	for _, lc := range r.LuresChanged {
		fmt.Fprintf(&b, "~ Custom lure %s changed: %s\n", lc.Path, strings.Join(lc.Changes, "; "))
	}
	if len(r.HostsAdded) > 0 {
		fmt.Fprintf(&b, "+ Hosts added (%d): %s\n", len(r.HostsAdded), strings.Join(r.HostsAdded, ", "))
	}
	if len(r.HostsRemoved) > 0 {
		fmt.Fprintf(&b, "- Hosts removed (%d): %s\n", len(r.HostsRemoved), strings.Join(r.HostsRemoved, ", "))
	}
	return b.String()
}

func readScenarioFileNoSymlink(path string) ([]byte, error) {
	const limit = int64(scene.MaxConfigBytes)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("scenario file must not be a symlink")
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("scenario path must be a regular file")
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("file size %d exceeds %d byte limit", info.Size(), limit)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, opened) || !opened.Mode().IsRegular() || opened.Size() > limit {
		return nil, errors.New("scenario file changed while opening")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("file exceeds %d byte limit", limit)
	}
	return b, nil
}

func formatLureAccounts(accounts []scene.LureAccount) string {
	parts := make([]string, len(accounts))
	for i, a := range accounts {
		parts[i] = fmt.Sprintf("%s(%s|%s)", a.Username, a.Role, a.Scope)
	}
	sort.Strings(parts)
	return strings.Join(parts, ";")
}

func indexServices(svcs []scene.ServiceSpec) map[string]scene.ServiceSpec {
	m := make(map[string]scene.ServiceSpec, len(svcs))
	for _, s := range svcs {
		m[s.Slug] = s
	}
	return m
}

func compareService(a, b scene.ServiceSpec) []string {
	var diffs []string
	if a.Name != b.Name {
		diffs = append(diffs, fmt.Sprintf("name %q->%q", a.Name, b.Name))
	}
	if a.Owner != b.Owner {
		diffs = append(diffs, fmt.Sprintf("owner %q->%q", a.Owner, b.Owner))
	}
	if a.Port != b.Port {
		diffs = append(diffs, fmt.Sprintf("port %d->%d", a.Port, b.Port))
	}
	if a.Summary != b.Summary {
		diffs = append(diffs, fmt.Sprintf("summary %q->%q", a.Summary, b.Summary))
	}
	sort.Strings(diffs)
	return diffs
}

func indexCustomLures(lures []scene.CustomLure) map[string]scene.CustomLure {
	m := make(map[string]scene.CustomLure, len(lures))
	for _, l := range lures {
		m[l.Path] = l
	}
	return m
}

func compareCustomLure(a, b scene.CustomLure) []string {
	var diffs []string
	if a.ContentType != b.ContentType {
		diffs = append(diffs, fmt.Sprintf("content_type %q->%q", a.ContentType, b.ContentType))
	}
	if a.IssueToken != b.IssueToken {
		diffs = append(diffs, fmt.Sprintf("issue_token %v->%v", a.IssueToken, b.IssueToken))
	}
	if a.Category != b.Category {
		diffs = append(diffs, fmt.Sprintf("category %q->%q", a.Category, b.Category))
	}
	if a.BodyTemplate != b.BodyTemplate {
		diffs = append(diffs, fmt.Sprintf("body_template (%dB->%dB)", len(a.BodyTemplate), len(b.BodyTemplate)))
	}
	sort.Strings(diffs)
	return diffs
}

func makeSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, s := range items {
		m[s] = true
	}
	return m
}

func sortedStringMapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
