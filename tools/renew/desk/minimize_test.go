package desk

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/intake"
	"github.com/chuali-zi/Ouroboros/internal/renew"
)

func TestMinimizedExercise(t *testing.T) {
	d, _, _ := mappingExercise(t)
	if d.Example("private") != nil {
		t.Fatal("unexpected source download")
	}
	for _, sensitivity := range []bool{false, true} {
		opt := renew.Options{Variant: 2, Sensitivity: sensitivity}
		clean, err := d.Review("none", nil, "twelve", nil, opt)
		if err != nil || !clean.Exportable || clean.Minimization != nil {
			t.Fatal("unexpected reference", err)
		}
		z := d.ZIP()
		path, err := d.Preview(2)
		if err != nil {
			t.Fatal(err)
		}
		opt.Minimize = true
		full := &intake.Minimization{People: true, Contact: true, Notes: true, LocalKeys: true}
		for _, key := range []string{"private", "twelve"} {
			got, err := d.Review("none", nil, key, nil, opt)
			want := full
			if key == "twelve" {
				want = &intake.Minimization{LocalKeys: true}
			}
			if err != nil || !reflect.DeepEqual(got.Minimization, want) {
				t.Fatal("wrong category receipt", key, err)
			}
			got.Minimization = nil
			if !reflect.DeepEqual(got, clean) || !bytes.Equal(z, d.ZIP()) {
				t.Fatal("unexpected change to the candidate", key)
			}
			repeated, err := d.Preview(2)
			if err != nil || !reflect.DeepEqual(path, repeated) {
				t.Fatal("handover changed", key, err)
			}
		}
		got, err := d.Review("zip", z, "private", nil, opt)
		if err != nil || got.Status != "same" || !reflect.DeepEqual(got.Minimization, full) || !bytes.Equal(z, d.ZIP()) {
			t.Fatal("baseline mismatch", err)
		}
		opt.Minimize = false
		if _, err = d.Review("zip", z, "private", nil, opt); err == nil || len(d.ZIP()) != 0 {
			t.Fatal("disabling removal did not revoke an extra-column input")
		}
		if _, err = d.Preview(2); !errors.Is(err, ErrPreview) {
			t.Fatal("previous handover retained")
		}
	}
}

func TestMinimizedMappedInput(t *testing.T) {
	d, csv, book := mappingExercise(t)
	// Use a different synthetic value in the extra column. It must not
	// change the classification, report or bytes of any downstream file.
	attach := func(column string) []byte {
		lines := strings.Split(strings.TrimSpace(string(csv)), "\n")
		lines[0] += "," + column
		for i := 1; i < len(lines); i++ {
			lines[i] += ",\"PRIVATE-MARKER, omitted\""
		}
		return []byte(strings.Join(lines, "\n"))
	}
	for _, sensitivity := range []bool{false, true} {
		opt := renew.Options{Sensitivity: sensitivity}
		want, err := d.Review("none", nil, "sequence", nil, opt)
		if err != nil || want.Exportable == sensitivity {
			t.Fatal("unexpected reference", err)
		}
		z := d.ZIP()
		opt.Events, opt.Minimize, opt.Mapping = true, true, book
		for _, tc := range []struct {
			header   string
			category intake.Minimization
		}{
			{"经办人", intake.Minimization{People: true, LocalKeys: true}},
			{"电子邮箱", intake.Minimization{Contact: true, LocalKeys: true}},
			{"内部备注", intake.Minimization{Notes: true, LocalKeys: true}},
		} {
			got, err := d.Review("none", nil, "upload", attach(tc.header), opt)
			if err != nil || !reflect.DeepEqual(got.Minimization, &tc.category) {
				t.Fatal("unexpected category", err)
			}
			got.Minimization = nil
			if !reflect.DeepEqual(got, want) || !bytes.Equal(z, d.ZIP()) {
				t.Fatal("an extra column changed the batch or its hold")
			}
		}
	}

	on := renew.Options{Events: true, Mapping: book, Minimize: true}
	for _, tc := range []struct {
		key string
		raw []byte
		opt renew.Options
	}{
		{"upload", attach("站点"), on},
		{"upload", attach("地址"), on},
		{"upload", attach("未知列"), on},
		{"upload", attach("动作码"), on},
		{"upload", attach("工单备注信息"), on},
		{"upload", attach("经办人"), renew.Options{Events: true, Mapping: bytes.ReplaceAll(book, []byte("动作码"), []byte("经办人")), Minimize: true}},
		{"upload", csv, renew.Options{Minimize: true}},
		{"match", nil, renew.Options{Events: true, Minimize: true}},
	} {
		if _, err := d.Review("none", nil, "private", nil, renew.Options{Minimize: true}); err != nil || len(d.ZIP()) == 0 {
			t.Fatal("missing previous result", err)
		}
		r, err := d.Review("none", nil, tc.key, tc.raw, tc.opt)
		if err == nil || strings.Contains(err.Error(), "PRIVATE-MARKER") || r.Minimization != nil || len(d.ZIP()) != 0 {
			t.Fatal("invalid import produced a receipt or retained the prior download")
		}
	}
}
