package desk

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/renew"
)

func TestWholeOrderExercise(t *testing.T) {
	d, _, _ := mappingExercise(t)
	// Both exercises make the same full batch. Only the optional check
	// distinguishes them; it must never replace the full candidate.
	full, err := d.Compare("none", nil, "nine", nil, 0, false)
	if err != nil || full.Sensitivity != nil || !full.Exportable || full.Source != "events" {
		t.Fatal("unexpected default", err)
	}
	baseline := d.ZIP()
	checked := renew.Options{Sensitivity: true}
	good, err := d.Review("zip", baseline, "twelve", nil, checked)
	if err != nil || good.Status != "same" || !reflect.DeepEqual(good.Sensitivity, &renew.Sensitivity{State: "stable"}) ||
		!bytes.Equal(baseline, d.ZIP()) {
		t.Fatal("stable sample did not reproduce the previous package", err)
	}
	if _, err = d.Preview(2); err != nil {
		t.Fatal("missing handover", err)
	}
	held, err := d.Review("zip", baseline, "nine", nil, checked)
	want := &renew.Sensitivity{State: "changed", Paths: true, Shifts: true, Evidence: true}
	if err != nil || held.Status != "review" || held.Exportable || len(d.ZIP()) != 0 ||
		!reflect.DeepEqual(held.Sensitivity, want) || held.CandidateSHA != full.CandidateSHA ||
		!reflect.DeepEqual(held.Matches, good.Matches) {
		t.Fatal("a matching full digest must not authorize a held batch", err)
	}
	if _, err = d.Preview(2); !errors.Is(err, ErrPreview) {
		t.Fatal("previous handover retained")
	}
	// A different baseline must remain in force even with a stable sample.
	held, err = d.Review("demo", nil, "twelve", nil, checked)
	if err != nil || held.Exportable || len(d.ZIP()) != 0 || !reflect.DeepEqual(held.Sensitivity, &renew.Sensitivity{State: "deferred"}) {
		t.Fatal("ordinary comparison displaced", err)
	}
	for _, k := range []string{"nine", "twelve"} {
		if d.Example(k) != nil {
			t.Fatal("unexpected exercise download")
		}
	}
}

func TestWholeOrderInputs(t *testing.T) {
	d, csv, book := mappingExercise(t)
	want, err := d.Review("none", nil, "sequence", nil, renew.Options{Sensitivity: true})
	if err != nil || want.Sensitivity == nil || !want.Sensitivity.Insufficient {
		t.Fatal("expected a marginal standard sample", err)
	}
	for _, sample := range []string{"codes", "time", "upload"} {
		opt := renew.Options{Sensitivity: true}
		var raw []byte
		if sample == "upload" {
			raw, opt.Events, opt.Mapping = csv, true, book
		}
		got, err := d.Review("none", nil, sample, raw, opt)
		if err != nil || !reflect.DeepEqual(got, want) || len(d.ZIP()) != 0 {
			t.Fatal("same events gave different results", sample, err)
		}
	}
	for _, tc := range []struct {
		sample       string
		events       bool
		raw, mapping []byte
	}{
		{"match", true, nil, nil}, // a preset owns its mode
		{"upload", false, csv, nil},
		{"upload", false, csv, book},
		{"upload", true, csv, []byte{}},
		{"codes", true, nil, book},
		{"twelve", true, csv, nil},
	} {
		if _, err = d.Compare("demo", nil, "match", nil, 1, false); err != nil || len(d.ZIP()) == 0 {
			t.Fatal("missing previous result", err)
		}
		opt := renew.Options{Events: tc.events, Mapping: tc.mapping, Sensitivity: true}
		got, err := d.Review("none", nil, tc.sample, tc.raw, opt)
		if !errors.Is(err, ErrInput) || got.Exportable || len(d.ZIP()) != 0 {
			t.Fatal("an invalid check did not revoke the previous package", tc.sample, err)
		}
	}
}
