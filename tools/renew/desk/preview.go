package desk

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/chuali-zi/Ouroboros/internal/renewio"
	"github.com/chuali-zi/Ouroboros/internal/reviewpair"
	"github.com/chuali-zi/Ouroboros/internal/rotation"
)

var ErrPreview = errors.New("请先生成可复核的完整候选，再选择本批流程")

type Path struct {
	Returns  int `json:"returns"`
	Steps    int `json:"steps"`
	Archive  int `json:"archive_step"`
	Source   int `json:"source"`
	Next     int `json:"next"`
	Total    int `json:"total"`
	Checks   int `json:"checks"`
	AfterOne int `json:"after_one"`
	Checked  int `json:"checked"`
}
type Preview struct {
	Index       int      `json:"index"`
	Group       string   `json:"group"`
	Stages      []string `json:"stages"`
	PerCheck    int      `json:"per_check"`
	ScenarioSHA string   `json:"scenario_sha256"`
	ReviewSHA   string   `json:"review_sha256"`
	Direct      Path     `json:"direct"`
	Returned    Path     `json:"returned"`
}

func hexDigest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Open the exact bytes the operator can download. No sample is retained
// and no state is shared with either the other demonstration or a visitor.
func (d *Desk) Preview(index int) (Preview, error) {
	if d == nil || len(d.download) == 0 {
		return Preview{}, ErrPreview
	}
	files, err := renewio.Unpack(d.download)
	if err != nil || index < 1 || index > len(files)/2 {
		return Preview{}, ErrPreview
	}
	dir := ""
	if len(files) > 2 {
		dir = fmt.Sprintf("flow-%02d/", index)
	}
	scene, review := files[dir+"scenario.json"], files[dir+"review.json"]
	if reviewpair.Validate(scene, review) != nil {
		return Preview{}, ErrPreview
	}
	rules, err := rotation.Compile(scene)
	if err != nil {
		return Preview{}, ErrPreview
	}
	plan := rules.Plan()
	result := Preview{Index: index, Group: plan.Lines[0], PerCheck: plan.PerCheck, ScenarioSHA: hexDigest(scene), ReviewSHA: hexDigest(review)}
	for _, s := range plan.Stages {
		result.Stages = append(result.Stages, s.Title)
	}
	if result.Direct, err = play(rules, false); err != nil {
		return Preview{}, err
	}
	if result.Returned, err = play(rules, true); err != nil {
		return Preview{}, err
	}
	x, y := result.Direct, result.Returned
	if x.Source != y.Source || x.Next != y.Next || x.Total+1 != y.Total || x.Returns != 0 || y.Returns != 1 || x.Archive+2 != y.Archive {
		return Preview{}, ErrPreview
	}
	return result, nil
}

func play(rules *rotation.Rules, sendBack bool) (Path, error) {
	plan := rules.Plan()
	book, e := rules.New(rotation.DefaultLimit)
	if e != nil {
		return Path{}, ErrPreview
	}
	stop := len(plan.Stages)
	if sendBack {
		stop += 2
	}
	// The first ticket in the first group takes exactly one check per
	// stage. The returned path goes back once and then repeats that check.
	var archived rotation.Receipt
	for step := 1; step <= stop; step++ {
		action := "advance"
		if sendBack && step == 2 {
			action = "return"
		}
		r, s := book.Decide(step, 1, action)
		if s != rotation.OK || r.Before.ID != 1 || r.Before.Slot != 1 || (step == stop) != (r.Kind == "archive") {
			return Path{}, ErrPreview
		}
		archived = r
	}
	a := book.View()
	job := a.Jobs[0]
	if a.Archived != 1 || a.Step != stop || job != archived.After || job.ID != 1+len(a.Jobs) || job.Source != 1 || job.Carried != sendBack {
		return Path{}, ErrPreview
	}
	if r, s := book.Read(stop); s != rotation.OK || r != archived {
		return Path{}, ErrPreview
	}
	if r, s := book.Decide(stop, 1, "advance"); s != rotation.Replayed || r != archived {
		return Path{}, ErrPreview
	}
	b := book.View()
	if a.Step != b.Step || a.Archived != b.Archived || a.Returns != b.Returns || !slices.Equal(a.Jobs, b.Jobs) {
		return Path{}, ErrPreview
	}
	r, s := book.Decide(stop+1, 1, "advance")
	if s != rotation.OK || r.Before != job || r.Added != min(job.Total, plan.PerCheck) || r.After.ID != job.ID {
		return Path{}, ErrPreview
	}
	done := book.View()
	if done.Archived != 1 || done.Step != stop+1 || done.Jobs[0] != r.After || !slices.Equal(done.Jobs[1:], a.Jobs[1:]) || book.Stop() != rotation.Stopped {
		return Path{}, ErrPreview
	}
	return Path{Returns: a.Returns, Steps: done.Step, Archive: stop, Source: job.Source, Next: job.ID, Total: job.Total,
		Checks: (job.Total + plan.PerCheck - 1) / plan.PerCheck, AfterOne: r.After.Stage, Checked: r.After.Checked}, nil
}
