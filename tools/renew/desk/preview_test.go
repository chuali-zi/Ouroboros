package desk

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestPreview(t *testing.T) {
	samples, e := Load(os.DirFS("../../../examples"))
	if e != nil {
		t.Fatal(e)
	}
	d, e := New(samples)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = d.Preview(1); e != ErrPreview {
		t.Fatal("preview before import")
	}
	var equal, additional int
	for _, key := range []string{"match", "time", "routes", "sequence"} {
		for _, v := range []int{1, 2, 7, 9999} {
			r, e := d.Compare("none", nil, key, nil, v, false)
			if e != nil || !r.Exportable {
				t.Fatal(e)
			}
			saved := d.ZIP()
			for _, f := range r.After {
				p, e := d.Preview(f.Index)
				if e != nil || p.Index != f.Index || p.PerCheck != f.PerCheck || !slices.Equal(p.Stages, f.Stages) || p.Group != f.Equipment[0]+" · 甲组" || p.ScenarioSHA != f.ScenarioSHA || p.ReviewSHA != f.ReviewSHA {
					t.Fatal(e, p, f)
				}
				x, y := p.Direct, p.Returned
				if x.Archive != len(f.Stages) || x.Returns != 0 || x.Total+1 != y.Total || y.Returns != 1 || y.Archive != x.Archive+2 || y.Source != 1 || x.Source != 1 || y.Next != x.Next {
					t.Fatal(x, y)
				}
				for _, path := range []Path{x, y} {
					if path.Steps != path.Archive+1 || path.Checks != (path.Total+p.PerCheck-1)/p.PerCheck ||
						path.Total > p.PerCheck && (path.AfterOne != 1 || path.Checked != p.PerCheck) ||
						path.Total <= p.PerCheck && (path.AfterOne != 2 || path.Checked != 0) {
						t.Fatal(path)
					}
				}
				switch y.Checks - x.Checks {
				case 0:
					equal++
				case 1:
					additional++
				default:
					t.Fatal(x, y)
				}
				p2, e := d.Preview(f.Index)
				if e != nil || !reflect.DeepEqual(p, p2) || !bytes.Equal(saved, d.ZIP()) {
					t.Fatal("preview changed generation")
				}
				raw, _ := json.Marshal(p)
				if strings.Contains(string(raw), "DEMO-") || strings.Contains(string(raw), "SYNTHETIC-") {
					t.Fatal("identifier in preview")
				}
			}
			for _, i := range []int{-1, 0, len(r.After) + 1} {
				if _, e = d.Preview(i); e != ErrPreview {
					t.Fatal("index", i)
				}
			}
		}
	}
	if equal == 0 || additional == 0 {
		t.Fatal("need both workload cases")
	}
	d.download[0]++
	if _, e = d.Preview(1); e != ErrPreview {
		t.Fatal("malformed archive accepted")
	}
	d.Compare("demo", nil, "missing", nil, 0, false)
	if _, e = d.Preview(1); e != ErrPreview {
		t.Fatal("held comparison exposed a preview")
	}
}
