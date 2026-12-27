package main

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/tools/cycles/audit"
	"github.com/chuali-zi/Ouroboros/tools/recap/evidence"
)

// The lab pins a copy of this scenario for independent HTTP measurements.
// No lab files, model choices or timers are needed to build this demo.
//
//go:embed deep.json
var deepRules []byte

// deepSample captures the product engine, not a drawing of an expected curve.
// Its artificial clock is for deterministic display only. Session identifiers
// are replaced before marshaling. Each ending uses a fresh store.
func deepSample(stop string) ([]byte, error) {
	const origin = "W-760001"
	w, e := scene.Compile(deepRules)
	if e != nil {
		return nil, e
	}
	limits := engine.Defaults()
	rounds := 64
	switch stop {
	case audit.WriteLimit:
		rounds = 23
	case audit.Clear, audit.RoundLimit:
		limits.Writes, limits.Steps = 65, 256
	default:
		return nil, errors.New("bad example ending")
	}
	clock := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	s, e := engine.New(w, limits, func() time.Time { return clock })
	if e != nil {
		return nil, e
	}
	cookie := ""
	step := 0
	visit := func(req scene.Request, code int) {
		if e != nil {
			return
		}
		clock = clock.Add(time.Second)
		step++
		reply := s.Do(cookie, req, func(v scene.View) ([]byte, error) { return json.Marshal(v) })
		if reply.Status != code {
			e = fmt.Errorf("deep example step %d: unexpected status %d", step, reply.Status)
			return
		}
		if reply.Cookie != "" {
			cookie = reply.Cookie
		}
	}
	open := func(id string) { visit(scene.Request{Kind: scene.Ticket, ID: id}, 200) }
	review := func(i int, decision string) {
		id := origin
		if i != 0 {
			id = fmt.Sprintf("F-0001%02d", i)
		}
		visit(scene.Request{Kind: scene.Review, ID: id, Revision: i + 1, Key: fmt.Sprintf("example-deep-%d", i), Decision: decision}, 200)
	}
	visit(scene.Request{Kind: scene.Queue, Page: 1}, 200)
	visit(scene.Request{Kind: scene.Ticket, ID: "F-000101"}, 404)
	open(origin)
	for _, id := range []string{"D-0001I33T", "D-0001I33V"} {
		visit(scene.Request{Kind: scene.Document, ID: id}, 200)
	}
	for i := range rounds {
		review(i, "recheck")
		open(fmt.Sprintf("F-0001%02d", i+1))
		open(origin)
	}
	end := "recheck"
	if stop == audit.Clear {
		end = "accepted"
	}
	review(rounds, end)
	open(origin)
	visit(scene.Request{Kind: scene.Receipt, ID: "R-410001"}, 200)
	review(0, "recheck")
	for j := range (rounds + 5) / 6 {
		visit(scene.Request{Kind: scene.Followups, Page: j + 1}, 200)
	}
	if e != nil {
		return nil, e
	}
	v := s.Snapshot()
	if len(v.Active) != 1 || len(v.Recent) != 0 || v.Total.Replays != 1 || v.Total.Errors != 1 || len(v.Events) != step {
		return nil, audit.ErrFlow
	}
	const anon = "DEMO-01"
	v.Active[0].ID = anon
	for i := range v.Events {
		v.Events[i].Session = anon
	}
	for i := range v.Signals.Items {
		v.Signals.Items[i].Session = anon
	}
	raw, e := json.Marshal(evidence.Export{Mode: "demo", Snapshot: v})
	if e != nil {
		return nil, e
	}
	report, e := audit.Read(raw, deepRules)
	if e != nil {
		return nil, e
	}
	if len(report.Chains) != 1 || report.Chains[0].State != stop || report.Issued != rounds || report.Opened != rounds || report.Increase != rounds || report.Changed != rounds || report.Reviews != rounds+1 {
		return nil, audit.ErrFlow
	}
	return raw, nil
}
