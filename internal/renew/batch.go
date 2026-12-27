// Package renew compares one complete, previously reviewed synthetic batch
// with a candidate inferred locally. It cannot write or serve either batch.
package renew

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
	"github.com/chuali-zi/Ouroboros/internal/renewio"
	"github.com/chuali-zi/Ouroboros/internal/reviewpair"
	"github.com/chuali-zi/Ouroboros/internal/rotation"
)

var (
	ErrBaseline  = errors.New("旧批次不完整或无法复核，请选择同一来源的完整合成批次")
	ErrAnchor    = errors.New("旧批次与指定的复核摘要不一致")
	ErrCandidate = errors.New("没有通过合成批次的一致性检查，请返回适配台复核")
)

const (
	groupNote = "已分开生成多条业务流程。本场景的对象、班次与附件档只由同组工单决定。"
	generic   = "行业通用对象"
	supported = "多张工单一致的环节顺序"
)

// Flow exposes only facts in publicly generated files. Its index is valid
// within this batch, not a persistent identifier for a business process.
type Flow struct {
	Index       int      `json:"index"`
	Industry    string   `json:"industry"`
	Equipment   []string `json:"equipment"`
	Stages      []string `json:"stages"`
	Basis       string   `json:"basis"`
	Assets      string   `json:"assets"`
	Process     string   `json:"process"`
	Load        string   `json:"load"`
	Shifts      string   `json:"shifts"`
	Notes       []string `json:"notes"`
	Variant     int      `json:"variant"`
	MaxPending  int      `json:"max_pending"`
	PerCheck    int      `json:"per_check"`
	ScenarioSHA string   `json:"scenario_sha256"`
	ReviewSHA   string   `json:"review_sha256"`
}

type batch struct {
	flows   []Flow
	files   renewio.Files
	digest  string
	variant int
}

func sha(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// A batch identifier covers the fixed member names and file bytes. ZIP
// timestamp, compression method and incoming entry order are irrelevant.
func fingerprint(files renewio.Files) string {
	paths := make([]string, 0, len(files))
	for key := range files {
		paths = append(paths, key)
	}
	slices.Sort(paths)
	h := sha256.New()
	h.Write([]byte("ouroboros-renew-v1\x00"))
	for _, name := range paths {
		h.Write([]byte(name))
		h.Write([]byte{0})
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(files[name]))))
		h.Write(files[name])
	}
	return hex.EncodeToString(h.Sum(nil))
}

func prefix(i, n int) string {
	if n == 1 {
		return ""
	}
	return fmt.Sprintf("flow-%02d/", i)
}
func (b batch) pair(i int) ([]byte, []byte) {
	dir := prefix(i, len(b.flows))
	return b.files[dir+"scenario.json"], b.files[dir+"review.json"]
}

func describe(index, count int, scenario, review []byte, prior bool) (Flow, adapt.Flow, error) {
	bad := func() (Flow, adapt.Flow, error) { return Flow{}, adapt.Flow{}, ErrBaseline }
	if len(scenario) == 0 || len(scenario) > 32<<10 || len(review) == 0 || len(review) > 32<<10 {
		return bad()
	}
	// Bytes supplied by a caller must pass the stricter regeneration
	// check before *any* decoded field can enter the comparison.
	if prior && reviewpair.Validate(scenario, review) != nil {
		return bad()
	}
	var r adapt.Report
	if json.Unmarshal(review, &r) != nil || len(r.Summary) == 0 || (count > 1) != (r.Summary[0] == groupNote) {
		return bad()
	}
	if !prior && r.Process == supported && reviewpair.Validate(scenario, review) != nil {
		return bad()
	}
	rules, err := rotation.Compile(scenario)
	if err != nil {
		return bad()
	}
	p := rules.Plan()
	if p.Profile != r.Scenario || len(p.Lines) < 2 || len(p.Lines)%2 != 0 {
		return bad()
	}
	f := Flow{Index: index, Industry: r.Industry, Basis: r.Basis, Assets: r.Assets, Process: r.Process, Load: r.Load, Shifts: r.Shifts,
		Notes: append([]string{}, r.ReviewNotes...), Variant: r.Variant, MaxPending: p.MaxPending, PerCheck: p.PerCheck, ScenarioSHA: sha(scenario), ReviewSHA: sha(review)}
	for _, stage := range p.Stages {
		f.Stages = append(f.Stages, stage.Title)
	}
	if r.Assets == generic {
		f.Equipment = slices.Clone(p.Lines)
	} else {
		for i := 0; i < len(p.Lines); i += 2 {
			name, ok := strings.CutSuffix(p.Lines[i], " · 甲组")
			if !ok || name == "" || p.Lines[i+1] != name+" · 乙组" {
				return bad()
			}
			f.Equipment = append(f.Equipment, name)
		}
	}
	link := adapt.Flow{Choice: adapt.Choice{Index: index, Steps: f.Stages, Equipment: f.Equipment}, Directory: fmt.Sprintf("flow-%02d", index), Profile: p.Profile}
	return f, link, nil
}

// Recreate an index from the verified pairs. Never use an index entry as
// a path or trust a separately supplied label. A group member detached via
// -scope cannot stand in for the complete original batch.
func inspect(files renewio.Files, prior bool) (batch, error) {
	n := len(files) / 2
	if n < 1 || n > adapt.MaxFlows || n == 1 && len(files) != 2 || n > 1 && len(files) != 2*n+1 {
		return batch{}, ErrBaseline
	}
	b := batch{files: files, flows: make([]Flow, n)}
	var links []adapt.Flow
	for i := 1; i <= n; i++ {
		s, r := b.pair(i)
		f, link, e := describe(i, n, s, r, prior)
		if e != nil {
			return batch{}, ErrBaseline
		}
		if i == 1 {
			b.variant = f.Variant
		} else if f.Variant != b.variant || f.Industry != b.flows[0].Industry || f.Basis != b.flows[0].Basis {
			return batch{}, ErrBaseline
		}
		b.flows[i-1] = f
		links = append(links, link)
	}
	if n > 1 {
		raw, e := json.MarshalIndent(struct {
			Schema  string       `json:"schema"`
			Variant int          `json:"variant"`
			Flows   []adapt.Flow `json:"flows"`
		}{"ouroboros-flows-v1", b.variant, links}, "", "  ")
		if e != nil || !bytes.Equal(files["index.json"], append(raw, '\n')) {
			return batch{}, ErrBaseline
		}
	}
	b.digest = fingerprint(files)
	return b, nil
}

func render(items []adapt.Template, variant int) (batch, error) {
	c, e := adapt.Assemble(items, variant)
	if e != nil {
		return batch{}, ErrCandidate
	}
	files := renewio.Files{}
	if len(c.Flows) > 1 {
		files["index.json"] = c.Index
	}
	for i := range c.Flows {
		dir := prefix(i+1, len(c.Flows))
		files[dir+"scenario.json"] = c.Profiles[i]
		files[dir+"review.json"] = c.Reviews[i]
	}
	b, e := inspect(files, false)
	if e != nil {
		return batch{}, ErrCandidate
	}
	return b, nil
}
