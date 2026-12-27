package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"time"
)

type observation struct {
	trial
	strict, actual, check string
	found                 marks
	samePublic, sameZIP   bool
	written               bool
	issues                []string
}

func (o *observation) expect(ok bool, message string) {
	if !ok {
		o.issues = append(o.issues, message)
	}
}

func (r *run) measure(t trial, old result) (observation, result, error) {
	clean, input := t.build()
	o := observation{trial: t}
	var control, strict result
	var err error
	if t.paired() || t.form.ordinary {
		control, err = r.control(t.form, clean, old)
		if err != nil {
			return o, result{}, fmt.Errorf("control: %w", err)
		}
		want := t.status
		if t.form.ordinary {
			want = "initial"
		}
		o.expect(control.Status == want, "clean decision")
	}
	// Every source with additional columns also runs without -minimize.
	// If the actual input is the clean control that run is already done.
	if control.Status != "" && bytes.Equal(clean.csv, input.csv) && bytes.Equal(clean.mapping, input.mapping) {
		strict = control
	} else {
		strict, err = r.call(r.binary, t.form, input, old, false)
		if err != nil {
			return o, result{}, fmt.Errorf("strict: %w", err)
		}
	}
	o.strict = strict.Status
	wantStrict := "invalid"
	if t.form.ordinary {
		wantStrict = "initial"
	} else if t.paired() && len(t.extra) == 0 {
		wantStrict = t.status
	}
	o.expect(o.strict == wantStrict, "strict decision")

	observed, err := r.call(r.binary, t.form, input, old, true)
	if err != nil {
		return o, result{}, fmt.Errorf("minimized: %w", err)
	}
	o.actual, o.check = observed.Status, observed.checkState()
	o.written, o.found = observed.zip != nil, observed.removed
	o.expect(o.actual == t.status, "minimized decision")
	if t.paired() {
		o.samePublic = bytes.Equal(observed.public, control.public)
		o.sameZIP = observed.zip != nil && bytes.Equal(observed.zip, control.zip)
		o.expect(o.found == t.want, "wrong removal classes")
		o.expect(o.samePublic, "public JSON differs")
		o.expect(o.check == t.form.check && observed.corresponds(t.form), "business labels or sensitivity")
		if t.status == "review" {
			o.expect(!o.written && control.zip == nil, "review wrote ZIP")
		} else {
			o.expect(o.sameZIP, "ZIP differs")
			if t.status == "same" {
				o.expect(bytes.Equal(old.zip, observed.zip), "same decision changed baseline")
			} else if t.status == "variant" {
				o.expect(!bytes.Equal(old.zip, observed.zip), "variant unexpectedly identical")
			}
		}
	} else {
		o.expect(!o.written, "ZIP on rejection")
	}
	return o, control, nil
}

type summary struct {
	rows                            []observation
	calls, controls, historical     int
	paired, identical, held, failed int
}

func measure(binary, previous string) (summary, error) {
	var s summary
	dir, err := os.MkdirTemp("", "ouroboros-mincheck-*")
	if err != nil {
		return s, err
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	r := run{ctx: ctx, dir: dir, binary: binary, previous: previous, cache: map[cacheKey]result{}}
	bases := map[string]result{}
	for _, t := range design() {
		o, control, err := r.measure(t, bases[t.form.base])
		if err != nil {
			return s, fmt.Errorf("%s: %w", t.id, err)
		}
		bases[t.id] = control
		s.rows = append(s.rows, o)
		if o.paired() {
			s.paired++
			if o.sameZIP {
				s.identical++
			}
			if o.actual == "review" {
				s.held++
			}
		}
		if len(o.issues) > 0 {
			s.failed++
		}
	}
	s.calls, s.controls, s.historical = r.calls, r.controls, r.historical
	return s, nil
}
