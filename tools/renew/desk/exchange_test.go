package desk

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/renew"
	"github.com/chuali-zi/Ouroboros/internal/renewio"
)

func wire(r renew.Report) []byte {
	b, _ := json.Marshal(map[string]any{"report": r})
	return b
}

func TestWorkerExportTransfer(t *testing.T) {
	data, e := Load(os.DirFS("../../../examples"))
	if e != nil {
		t.Fatal(e)
	}
	worker, e := New(data)
	if e != nil {
		t.Fatal(e)
	}
	ui, e := New(data)
	if e != nil {
		t.Fatal(e)
	}
	for _, which := range []string{"private", "twelve", "codes", "match", "routes"} {
		opts := renew.Options{Minimize: which == "private", Sensitivity: which == "private" || which == "twelve"}
		initial, err := worker.Review("none", nil, which, nil, opts)
		if err != nil || !initial.Exportable {
			t.Fatal(which, err)
		}
		old := worker.ZIP()
		for _, mode := range []string{"initial", "same", "variant"} {
			r := initial
			if mode != "initial" {
				if mode == "variant" {
					opts.Variant = 7
				}
				r, err = worker.Review("zip", old, which, nil, opts)
				if err != nil || r.Status != mode {
					t.Fatal(which, mode, err)
				}
			}
			raw, z := wire(r), worker.ZIP()
			if !ui.Accept(raw, z) {
				t.Fatal("refused valid result", which, mode)
			}
			clear(z)
			if !bytes.Equal(ui.ZIP(), worker.ZIP()) {
				t.Fatal("worker still owns UI bytes")
			}
			for i := range r.After {
				p, err := ui.Preview(i + 1)
				if err != nil || p.ScenarioSHA != r.After[i].ScenarioSHA || p.ReviewSHA != r.After[i].ReviewSHA {
					t.Fatal(err)
				}
			}
		}
	}
}

func TestNoStaleWorkerExport(t *testing.T) {
	data, e := Load(os.DirFS("../../../examples"))
	if e != nil {
		t.Fatal(e)
	}
	d, e := New(data)
	if e != nil {
		t.Fatal(e)
	}
	r, e := d.Review("none", nil, "private", nil, renew.Options{Minimize: true, Sensitivity: true})
	if e != nil || !r.Exportable {
		t.Fatal(e)
	}
	z, raw := d.ZIP(), wire(r)
	reject := func(text, archive []byte) {
		t.Helper()
		if !d.Accept(raw, z) {
			t.Fatal("restore")
		}
		if d.Accept(text, archive) || len(d.ZIP()) != 0 {
			t.Fatal("stale or wrong download")
		}
		if _, e := d.Preview(1); e == nil {
			t.Fatal("stale preview")
		}
	}
	reject(nil, z)
	reject(append(bytes.Clone(raw), '\n'), z)
	reject(bytes.Replace(raw, []byte("{"), []byte(`{"x":0,`), 1), z)
	reject(make([]byte, (256<<10)+1), z)
	reject(raw, nil)
	reject(raw, append(bytes.Clone(z), 0))
	reject(raw, make([]byte, (600<<10)+1))
	_, err := d.Review("none", nil, "routes", nil, renew.Options{})
	if err != nil {
		t.Fatal(err)
	}
	reject(raw, d.ZIP())
	files, e := renewio.Unpack(z)
	if e != nil {
		t.Fatal(e)
	}
	files["flow-01/scenario.json"] = files["flow-02/scenario.json"]
	bad, e := renewio.Pack(files)
	if e != nil {
		t.Fatal(e)
	}
	reject(raw, bad)
	for _, change := range []func(*renew.Report){
		func(x *renew.Report) { x.Status = "review" },
		func(x *renew.Report) { x.CandidateSHA = "other" },
		func(x *renew.Report) { x.Minimization.LocalKeys = false },
		func(x *renew.Report) { x.Quality.MissingShift = true },
		func(x *renew.Report) { x.Sensitivity.State = "changed" },
		func(x *renew.Report) { x.Exportable = false },
		func(x *renew.Report) { x.After[0].Equipment[0] = "other" },
		func(x *renew.Report) { x.After[0].Stages[0] = "other" },
		func(x *renew.Report) { x.Matches[0].Verdict = "missing" },
		func(x *renew.Report) { x.Before = x.After },
		func(x *renew.Report) { x.Reasons = []string{"changed"} },
	} {
		var v struct {
			Report renew.Report `json:"report"`
		}
		if json.Unmarshal(raw, &v) != nil {
			t.Fatal("wire")
		}
		change(&v.Report)
		reject(wire(v.Report), z)
	}
}
