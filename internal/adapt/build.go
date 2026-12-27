package adapt

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"strconv"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// Report describes the synthesis choices. Its identifier comes only from the
// public synthetic config. There is intentionally no identity for a sample.
type Report struct {
	Schema      string   `json:"schema"`
	Industry    string   `json:"industry"`
	Code        string   `json:"code"`
	Basis       string   `json:"basis"`
	Assets      string   `json:"assets"`
	Process     string   `json:"process"`
	Load        string   `json:"load"`
	Shifts      string   `json:"shifts"`
	Summary     []string `json:"summary"`
	ReviewNotes []string `json:"review_notes,omitempty"`
	Variant     int      `json:"variant"`
	Scenario    string   `json:"scenario_id"`
	Roots       int      `json:"synthetic_tickets"`
	Documents   int      `json:"initial_documents"`
	Example     Example  `json:"example"`
}

type Example struct {
	Ticket   string   `json:"ticket"`
	Asset    string   `json:"asset"`
	Listed   int      `json:"listed"`
	Counts   []int    `json:"counts"`
	Children []string `json:"children"`
}

type Output struct {
	Scenario []byte
	Report   Report
}

var methods = [...]string{"", "行业列明确指定", "两个以上独立行业字段类别", "行业线索与重复业务类别相符", "使用者确认行业"}
var shiftLabels = [...]string{"通用交接", "", "两班交接", "三班交接"}
var loads = [...]struct {
	label      string
	gap, check int
}{
	{"标准档", 8, 2},
	{"少量附件", 4, 1},
	{"常规附件", 8, 2},
	{"较多附件", 12, 2},
}

// Only normalized, catalog-bound categories enter this function. Every string
// is drawn from the curated library or a fixed generator template.
func compose(p pattern, variant int) (scene.Profile, Report, error) {
	if p.Sector == 0 || int(p.Sector) > len(library) || int(p.Load) >= len(loads) || (p.Shifts != 0 && p.Shifts != 2 && p.Shifts != 3) || p.Basis < declared || p.Basis > manual {
		return scene.Profile{}, Report{}, ErrInternal
	}
	d := library[p.Sector-1]
	size := loads[p.Load]
	r := Report{Schema: "ouroboros-adapt-v1", Industry: d.label, Code: d.code, Basis: methods[p.Basis], Variant: variant, Load: size.label, Shifts: shiftLabels[p.Shifts]}
	s := scene.Profile{Version: "fit-" + d.code + "-v1", Title: d.title, Site: d.site + " · " + r.Shifts, Cycles: 24,
		Inventory: &scene.InventoryRules{MaxPending: size.gap, PerCheck: size.check},
		Trail:     &scene.TrailRules{}, Followup: &scene.FollowupRules{Rounds: (size.gap + size.check - 1) / size.check}}
	if p.Partitioned {
		r.Summary = append(r.Summary, "已分开生成多条业务流程。本场景的对象、班次与附件档只由同组工单决定。")
	}
	if p.Unlinked {
		r.ReviewNotes = append(r.ReviewNotes, "存在无法关联到工单的记录，这些记录没有参与流程分组。")
	}
	if p.IncompleteAssets {
		r.ReviewNotes = append(r.ReviewNotes, "部分工单的设备未能归入所示类别，已单独核对所示类别的附件档与班次。请复核设备范围。")
	}
	if p.Omitted {
		r.ReviewNotes = append(r.ReviewNotes, "部分工单未形成有充分支持的完整顺序，未纳入本场景。")
	}
	if p.Shape {
		r.Summary = append(r.Summary, "仅使用字段名，未读取业务记录。")
	} else if !p.HasKey {
		r.Summary = append(r.Summary, "没有可用的工单编号列，未推断跨行流程。")
	}
	if p.Assets == 0 {
		s.Lines = append(s.Lines, d.defaults[:]...)
		r.Assets = "行业通用对象"
		r.ReviewNotes = append(r.ReviewNotes, "采用行业通用对象，请核对设备是否适用。")
	} else {
		if p.Assets>>len(d.assets) != 0 {
			return scene.Profile{}, Report{}, ErrInternal
		}
		r.Assets = "至少三张不同工单支持的类别"
		for i, x := range d.assets {
			if p.Assets&(1<<i) != 0 {
				s.Lines = append(s.Lines, x.label+" · 甲组", x.label+" · 乙组")
			}
		}
	}
	ids := p.Stages
	if ids == (route{}) {
		copy(ids[:], d.standard)
		r.Process = "行业基础流程"
		r.ReviewNotes = append(r.ReviewNotes, "采用行业基础流程，请核对实际交接顺序。")
	} else {
		r.Process = "多张工单一致的环节顺序"
	}
	var last uint8
	for i, id := range ids {
		if id == 0 {
			break
		}
		if int(id) > len(d.steps) || i == 0 && id != 1 {
			return scene.Profile{}, Report{}, ErrInternal
		}
		t := d.steps[id-1]
		note := "按同一批次核对" + t.docket + "与" + t.evidence + "。"
		if last != 0 {
			note += "上一步依据为" + d.steps[last-1].docket + "。"
		}
		s.Stages = append(s.Stages, scene.Stage{
			Title: t.label, Checks: []string{"核对" + t.docket, "复查" + t.evidence}, Note: note})
		s.Trail.Stations = append(s.Trail.Stations, t.station)
		s.Followup.Checks = append(s.Followup.Checks, scene.Check{
			Label: "复核" + t.docket,
			Note:  "调阅" + t.evidence + "，与上次移交回执比对，更新待核附件的清点结果。"})
		last = id
	}
	if len(s.Stages) < 3 || int(last) != len(d.steps) {
		return scene.Profile{}, Report{}, ErrInternal
	}
	s.Trail.Depth = 3 * len(s.Stages)
	r.Summary = append(r.Summary, "只输出受控类别和合成关系。原始列名、编号、人员、地址、原文、行数和精确业务量均不输出。")
	r.Summary = append(r.Summary, "行业、业务类别与典型顺序仍可能具有敏感性。请在授权范围内复核场景。")
	return s, r, nil
}

// Template is safe to keep in place of the input. Its fields are deliberately
// private so importers cannot inject raw text or combine unrelated sectors.
type Template struct{ values pattern }

func Analyze(raw []byte, sector string) (Template, error) {
	p, e := extract(raw, Options{Sector: sector})
	if e != nil {
		return Template{}, e
	}
	return Template{values: p}, nil
}

func (t Template) Render(variant int) (Output, error) {
	if variant < 1 || variant > 9999 {
		return Output{}, ErrOption
	}
	if t.values.Sector == 0 {
		return Output{}, ErrWeak
	}
	return synthesize(t.values, variant)
}

func Generate(raw []byte, options Options) (Output, error) {
	if options.Variant < 0 || options.Variant > 9999 {
		return Output{}, ErrOption
	}
	t, e := Analyze(raw, options.Sector)
	if e != nil {
		return Output{}, e
	}
	return t.Render(max(1, options.Variant))
}

// Review is emitted identically by the browser and native tools.
func (o Output) Review() ([]byte, error) {
	if len(o.Scenario) == 0 || o.Report.Scenario == "" {
		return nil, ErrInternal
	}
	b, e := json.MarshalIndent(o.Report, "", "  ")
	if e != nil {
		return nil, ErrInternal
	}
	return append(b, '\n'), nil
}

func synthesize(p pattern, variant int) (Output, error) {
	s, r, e := compose(p, variant)
	if e != nil {
		return Output{}, e
	}
	// Seed only from the synthetic profile and a separately chosen variant.
	// No sample digest, case token or exact source statistic is used.
	public, err := json.Marshal(s)
	if err != nil {
		return Output{}, ErrInternal
	}
	digest := sha256.Sum256(append(public, []byte("#"+strconv.Itoa(variant))...))
	s.Seed = binary.BigEndian.Uint32(digest[:4])
	// The first visible ticket should demonstrate at least two changing
	// rounds. Select deterministically, without looking at any visitor.
	for i := 0; i < 128; i++ {
		s.Seed++
		if s.Seed == 0 {
			continue
		}
		raw, e := json.MarshalIndent(s, "", "  ")
		if e != nil {
			return Output{}, ErrInternal
		}
		raw = append(raw, '\n')
		w, e := scene.Compile(raw)
		if e != nil {
			return Output{}, ErrInternal
		}
		example, retry, e := exercise(w, s.Inventory.PerCheck)
		if e != nil {
			return Output{}, e
		}
		if retry {
			continue
		}
		covered, e := represented(w, s.Lines)
		if e != nil {
			return Output{}, e
		}
		if !covered {
			continue
		}
		r.Example = example
		r.Scenario = w.ID()
		r.Roots = scene.Lanes * w.Count()
		r.Documents = r.Roots * 2 * w.Depth()
		return Output{Scenario: raw, Report: r}, nil
	}
	return Output{}, ErrInternal
}
