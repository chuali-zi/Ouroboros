package adapt

import (
	"encoding/json"
	"fmt"
)

// Flow links an opaque directory to its catalog description and generated
// profile. The same index and public files are used by CLI and WebAssembly.
type Flow struct {
	Choice
	Directory string `json:"directory"`
	Profile   string `json:"scenario_id"`
}

type Collection struct {
	Index    []byte
	Flows    []Flow
	Profiles [][]byte
	Reviews  [][]byte
}

// Assemble renders all workflows before exposing any. The caller can save
// one profile without losing which workflow the operator selected.
func Assemble(templates []Template, variant int) (Collection, error) {
	var c Collection
	if len(templates) < 1 || len(templates) > MaxFlows {
		return Collection{}, ErrScope
	}
	for i, t := range templates {
		if t.values.Sector != templates[0].values.Sector {
			return Collection{}, ErrMixed
		}
		out, e := t.Render(variant)
		if e != nil {
			return Collection{}, e
		}
		r, e := out.Review()
		if e != nil {
			return Collection{}, e
		}
		f := Flow{t.Choice(i + 1), fmt.Sprintf("flow-%02d", i+1), out.Report.Scenario}
		c.Flows = append(c.Flows, f)
		c.Profiles = append(c.Profiles, out.Scenario)
		c.Reviews = append(c.Reviews, r)
	}
	b, e := json.MarshalIndent(struct {
		Schema  string `json:"schema"`
		Variant int    `json:"variant"`
		Flows   []Flow `json:"flows"`
	}{"ouroboros-flows-v1", variant, c.Flows}, "", "  ")
	if e != nil {
		return Collection{}, ErrInternal
	}
	c.Index = append(b, '\n')
	return c, nil
}
