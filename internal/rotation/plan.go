package rotation

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

type Stage struct {
	Title    string `json:"title"`
	Station  string `json:"station"`
	Check    string `json:"check"`
	Evidence string `json:"evidence"`
}

type Plan struct {
	Profile    string   `json:"profile"`
	Title      string   `json:"title"`
	Lines      []string `json:"lines"`
	Stages     []Stage  `json:"stages"`
	MaxPending int      `json:"max_pending"`
	PerCheck   int      `json:"per_check"`
}

// Rules is immutable after compilation. Copies of the public plan must not
// allow mutation of the common rule set shared by independent visitors.
type Rules struct {
	plan   Plan
	offset int
}

func (r *Rules) Plan() Plan {
	p := r.plan
	p.Stages = slices.Clone(p.Stages)
	p.Lines = slices.Clone(p.Lines)
	return p
}

var ErrProfile = errors.New("请选择已复核、未改写的适配器合成场景文件")

// Compile accepts the v1 adapter shape, not a raw table, index or review.
// Format and bounds are checked here. This is not an authenticity check:
// the operator remains responsible for the source and approved content.
func Compile(raw []byte) (*Rules, error) {
	world, err := scene.Compile(raw)
	if err != nil {
		return nil, ErrProfile
	}
	var p scene.Profile
	if json.Unmarshal(raw, &p) != nil || p.Cycles != 24 || p.Inventory == nil || p.Followup == nil || p.Trail == nil || len(p.Stages) < 3 ||
		len(p.Trail.Stations) != len(p.Stages) || len(p.Followup.Checks) != len(p.Stages) || p.Trail.Depth != 3*len(p.Stages) ||
		len(p.Lines) > MaxLines || len(p.Lines) < 2 || len(p.Lines)%2 != 0 {
		return nil, ErrProfile
	}
	switch p.Version {
	case "fit-mining-v1", "fit-manufacturing-v1", "fit-medical-v1", "fit-logistics-v1":
	default:
		return nil, ErrProfile
	}
	m, c := p.Inventory.MaxPending, p.Inventory.PerCheck
	if !((m == 4 && c == 1) || ((m == 8 || m == 12) && c == 2)) || p.Followup.Rounds != m/c {
		return nil, ErrProfile
	}
	canonical, err := json.MarshalIndent(p, "", "  ")
	if err != nil || !bytes.Equal(append(canonical, '\n'), raw) {
		return nil, ErrProfile
	}
	out := Plan{Profile: world.ID(), Title: p.Title, Lines: p.Lines, MaxPending: m, PerCheck: c}
	for i, s := range p.Stages {
		out.Stages = append(out.Stages, Stage{s.Title, p.Trail.Stations[i], s.Checks[0], s.Checks[1]})
	}
	return &Rules{plan: out, offset: int(p.Seed % uint32(m-1))}, nil
}
