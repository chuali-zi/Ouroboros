package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"

	"github.com/chuali-zi/Ouroboros/lab/internal/harness"
)

const (
	observerSessions = 128
	feedCapacity     = 256
	eventCapacity    = 1024
)

var intervals = []int{1, 4, 16, 64, 128}

const measurementHeader = "through_sessions,every_sessions,steps,visitor_bytes,full_bytes,unchanged_status,unchanged_bytes,signals_total,received,missing,delta_bytes,empty_delta_bytes"

type measurement struct {
	through, every, steps, visitor, full, status, repeat, total, received, missing, delta, empty int
}

func (m measurement) write(w io.Writer) error {
	_, e := fmt.Fprintf(w, "%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d\n", m.through, m.every, m.steps, m.visitor, m.full, m.status, m.repeat, m.total, m.received, m.missing, m.delta, m.empty)
	return e
}

// All cursors see exactly the same sequence of decisions and snapshots.
// No visitor operation is performed between the paired observer reads.
func measure(ctx context.Context, binary string, out io.Writer) (err error) {
	spec, e := read("fixtures/workshop-v4.json", "仪表复核", false)
	if e != nil {
		return e
	}
	if spec.count() != 192 || spec.Inventory == nil || spec.Trail == nil {
		return errors.New("expected workshop-v4")
	}
	p, e := harness.Start(harness.Options{Binary: binary, Scenario: spec.path, Idle: 600, Lifetime: 2700, Steps: 128, Writes: maxWrites, Sessions: observerSessions, Events: eventCapacity})
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, p.Close()) }()
	var paths []trace
	var complete harness.Snapshot
	var history harness.SignalFeed
	var logs []measurement
	cursors := map[int]uint64{}
	prior := ""
	for i := 1; i <= observerSessions; i++ {
		t, e := execute(ctx, p.Client(), i, both, spec)
		if e != nil {
			return e
		}
		if e = shape(t, spec); e != nil {
			return e
		}
		paths = append(paths, t)
		snap, body, e := p.MeasureSnapshot(ctx, prior)
		if e != nil {
			return e
		}
		if body.Status != 200 || body.Tag == "" || body.Tag == prior || snap.Total.Sessions != uint64(i) || snap.Total.Steps != uint64(len(complete.Events)+t.Steps) || len(snap.Events) < t.Steps {
			return errors.New("changed snapshot was incomplete")
		}
		prior = body.Tag
		_, same, e := p.MeasureSnapshot(ctx, prior)
		if e != nil {
			return e
		}
		if same.Status != 304 || same.Bytes != 0 || same.Tag != prior {
			return errors.New("unexpected unchanged snapshot")
		}
		complete.Events = append(complete.Events, snap.Events[len(snap.Events)-t.Steps:]...)
		complete.Total = snap.Total
		complete.Active = snap.Active
		begin := max(0, len(complete.Events)-eventCapacity)
		if snap.Overwritten != uint64(begin) || !reflect.DeepEqual(snap.Events, complete.Events[begin:]) {
			return errors.New("noncontiguous events")
		}
		for _, every := range intervals {
			if i%every != 0 {
				continue
			}
			after := cursors[every]
			f, b, e := p.MeasureSignals(ctx, after)
			if e != nil {
				return e
			}
			if f.Started.IsZero() || !f.Started.Equal(snap.Signals.Started) || f.Latest != snap.Signals.Latest || f.Reset || f.Capacity != feedCapacity || f.Latest < after || b.Status != 200 {
				return errors.New("signal source changed")
			}
			cursors[every] = f.Latest
			if every == 1 {
				if f.Missing != 0 || len(f.Items) != len(t.expected) || f.Latest != history.Latest+uint64(len(t.expected)) || i > 1 && !f.Started.Equal(history.Started) {
					return errors.New("per-visit observation gap")
				}
				history.Started = f.Started
				history.Latest = f.Latest
				history.Items = append(history.Items, f.Items...)
				from := max(0, len(history.Items)-feedCapacity)
				if snap.Signals.Reset || snap.Signals.Missing != uint64(from) || !reflect.DeepEqual(history.Items[from:], snap.Signals.Items) {
					return errors.New("snapshot and signal source disagree")
				}
			}
			from := max(int(after), len(history.Items)-feedCapacity)
			if f.Missing != uint64(from)-after || !reflect.DeepEqual(history.Items[from:], f.Items) {
				return errors.New("signal evidence did not match its retained suffix")
			}
			logs = append(logs, measurement{i, every, int(snap.Total.Steps), int(snap.Total.Bytes), body.Bytes, same.Status, same.Bytes, int(f.Latest), len(f.Items), int(f.Missing), b.Bytes, 0})
		}
		empty, b, e := p.MeasureSignals(ctx, history.Latest)
		if e != nil {
			return e
		}
		if empty.Latest != history.Latest || len(empty.Items) != 0 || empty.Reset || empty.Missing != 0 || b.Status != 200 || b.Bytes <= 0 {
			return errors.New("unexpected no-change delta")
		}
		for j := len(logs) - 1; j >= 0 && logs[j].through == i; j-- {
			logs[j].empty = b.Bytes
		}
	}
	// Recompose only the validated suffixes, then reuse the independent
	// per-path evidence checker to verify every event and trigger point.
	if e = validate(paths, complete, history); e != nil {
		return e
	}
	if _, e = fmt.Fprintln(out, measurementHeader); e != nil {
		return e
	}
	for _, m := range logs {
		if e = m.write(out); e != nil {
			return e
		}
	}
	return nil
}
