//go:build js && wasm

package main

import (
	"encoding/json"
	"syscall/js"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
	"github.com/chuali-zi/Ouroboros/internal/rotation"
	"github.com/chuali-zi/Ouroboros/tools/adapt/change"
	"github.com/chuali-zi/Ouroboros/tools/internal/artifact"
	"github.com/chuali-zi/Ouroboros/tools/trial/sandbox"
)

// Browser state holds the narrow template, synthetic profile and optional
// in-memory trial only. It never retains the input file or its name.
type state struct {
	templates []adapt.Template
	all       adapt.Collection
	selected  int
	profile   []byte
	room      *sandbox.Room
	shift     *rotation.Rules
	books     [2]*rotation.Book
}

var current state

// A reference is opt-in and independent of switching the selected batch.
// It consists of controlled descriptors, never a copy of the prior sample.
var reference []change.Shape

func compare(p []js.Value) string {
	if len(p) != 1 || p[0].Type() != js.TypeString {
		return fail(adapt.ErrOption)
	}
	switch p[0].String() {
	case "pin":
		v, e := change.Capture(current.all)
		if e != nil {
			return fail(e)
		}
		reference = v
	case "release":
		reference = nil
	case "show":
	default:
		return fail(adapt.ErrOption)
	}
	var now []change.Shape
	if len(current.all.Flows) > 0 {
		v, e := change.Capture(current.all)
		if e != nil {
			return fail(e)
		}
		now = v
	}
	return reply(struct {
		Base   []change.Shape
		Active []change.Shape
		Diff   []change.Difference
	}{reference, now, change.Compare(reference, now)})
}

func reply(v any) string {
	b, e := json.Marshal(v)
	if e != nil {
		return `{"error":"内部输出异常，已停止处理。"}`
	}
	return string(b)
}
func fail(e error) string {
	return reply(map[string]string{"error": e.Error()})
}

func (s *state) activate(index int) string {
	if index < 0 || index >= len(s.all.Flows) {
		return fail(adapt.ErrScope)
	}
	s.selected = index
	s.profile = s.all.Profiles[index]
	s.room = nil
	s.shift = nil
	s.books = [2]*rotation.Book{}
	return reply(struct {
		Profile, Review []byte
		Choices         []adapt.Flow
		Current         int
	}{s.profile, s.all.Reviews[index], s.all.Flows, index + 1})
}
func (s *state) render(variant int) string {
	c, err := adapt.Assemble(s.templates, variant)
	if err != nil {
		*s = state{}
		return fail(err)
	}
	s.all = c
	return s.activate(s.selected)
}

func choose(p []js.Value) string {
	if len(p) != 1 || p[0].Type() != js.TypeNumber || p[0].Float() < 1 || p[0].Float() > adapt.MaxFlows || p[0].Float() != float64(p[0].Int()) {
		return fail(adapt.ErrScope)
	}
	return current.activate(p[0].Int() - 1)
}

func pack(p []js.Value) string {
	c := current.all
	if len(p) != 0 || len(c.Flows) < 2 {
		return fail(adapt.ErrScope)
	}
	files := []artifact.File{artifact.Regular("index.json", c.Index)}
	for i, f := range c.Flows {
		files = append(files, artifact.Regular(f.Directory+"/scenario.json", c.Profiles[i]), artifact.Regular(f.Directory+"/review.json", c.Reviews[i]))
	}
	z, e := artifact.Pack(files)
	if e != nil {
		return fail(adapt.ErrInternal)
	}
	return reply(struct{ Archive []byte }{z})
}

func load(p []js.Value) string {
	current = state{}
	if len(p) != 2 || p[0].Type() != js.TypeObject || !p[0].InstanceOf(js.Global().Get("Uint8Array")) || p[1].Type() != js.TypeString || len(p[1].String()) > 32 {
		return fail(adapt.ErrFormat)
	}
	n := p[0].Length()
	if n > adapt.MaxBytes {
		return fail(adapt.ErrLimit)
	}
	raw := make([]byte, n)
	js.CopyBytesToGo(raw, p[0])
	t, err := adapt.AnalyzeAll(raw, p[1].String())
	clear(raw)
	if err != nil {
		return fail(err)
	}
	current.templates = t
	return current.render(1)
}

// A preflight does not inspect records or keep any input column names.
func columns(p []js.Value) string {
	current = state{}
	if len(p) != 1 || p[0].Type() != js.TypeObject || !p[0].InstanceOf(js.Global().Get("Uint8Array")) {
		return fail(adapt.ErrColumns)
	}
	if p[0].Length() > adapt.MaxBytes {
		return fail(adapt.ErrLimit)
	}
	raw := make([]byte, p[0].Length())
	js.CopyBytesToGo(raw, p[0])
	plan, e := adapt.PlanColumns(raw)
	clear(raw)
	if e != nil {
		return fail(e)
	}
	return reply(plan)
}

func changeVariant(p []js.Value) string {
	if len(p) != 1 || p[0].Type() != js.TypeNumber || p[0].Float() < 1 || p[0].Float() > 9999 || p[0].Float() != float64(p[0].Int()) {
		return fail(adapt.ErrOption)
	}
	return current.render(p[0].Int())
}

func visit(p []js.Value) string {
	if len(p) != 2 || p[0].Type() != js.TypeString || p[1].Type() != js.TypeString || len(current.profile) == 0 {
		return fail(sandbox.ErrOperation)
	}
	action, id := p[0].String(), p[1].String()
	if len(action) > 12 || len(id) > 32 {
		return fail(sandbox.ErrOperation)
	}
	if action == "begin" {
		r, err := sandbox.New(current.profile, 1, false, time.Now)
		if err != nil {
			return fail(err)
		}
		current.room = r
	} else {
		if current.room == nil {
			return fail(sandbox.ErrOperation)
		}
		if action == "export" {
			b, e := current.room.Export()
			if e != nil {
				return fail(e)
			}
			return reply(struct{ Snapshot []byte }{b})
		}
		if e := current.room.Act(sandbox.Input{Action: action, ID: id}); e != nil {
			return fail(e)
		}
	}
	return reply(current.room.Screen())
}

// rotate is a separate, opt-in ledger over the current synthetic
// profile. It never reads the source batch or changes a first-ticket trial.
func rotate(p []js.Value) string {
	if len(p) != 2 || p[0].Type() != js.TypeString || p[1].Type() != js.TypeString || len(current.profile) == 0 {
		return fail(sandbox.ErrOperation)
	}
	var index int
	switch p[0].String() {
	case "A":
	case "B":
		index = 1
	default:
		return fail(sandbox.ErrOperation)
	}
	line := p[1].String()
	if len(line) > rotation.MaxLine {
		return fail(sandbox.ErrOperation)
	}
	if current.shift == nil {
		rules, err := rotation.Compile(current.profile)
		if err != nil {
			return fail(err)
		}
		current.shift = rules
	}
	if current.books[index] == nil || line == "restart" {
		book, err := current.shift.New(rotation.DefaultLimit)
		if err != nil {
			return fail(sandbox.ErrOperation)
		}
		current.books[index] = book
		if line == "restart" {
			line = "plan"
		}
	}
	return reply(current.books[index].Execute(line))
}

func main() {
	g := js.Global()
	for name, fn := range map[string]func([]js.Value) string{
		"fitRotation": rotate, "fitCompare": compare, "fitColumns": columns, "fitImport": load, "fitChoose": choose, "fitPack": pack, "fitVariant": changeVariant, "fitVisit": visit,
		"fitClear": func(_ []js.Value) string { current = state{}; return "{}" },
	} {
		g.Set(name, js.FuncOf(func(_ js.Value, p []js.Value) any { return fn(p) }))
	}
	select {}
}
