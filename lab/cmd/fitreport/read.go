// Command fitreport validates cumulative observations without starting a
// product or an adapter. Per-order expectations are sourced independently
// from the local HTTP control runs in results/adapted.csv.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"
)

type item struct{ pending, issued int }
type group struct {
	name, hash string
	rows       []item
}
type counts struct {
	Hash     string `json:"profile"`
	Roots    int    `json:"roots"`
	Imports  int    `json:"imports"`
	Pairs    int    `json:"pairs"`
	WithGap  int    `json:"started_pending"`
	Changed  int    `json:"reconciled"`
	Steps    int    `json:"steps"`
	Bytes    int64  `json:"success_bytes"`
	Orders   int    `json:"issued"`
	Writes   int    `json:"reviews"`
	Replays  int    `json:"replayed"`
	Missing  int    `json:"expected_404"`
	Released int    `json:"released"`
	Active   int    `json:"active"`
}
type point struct {
	Phase     string    `json:"phase"`
	Begin     time.Time `json:"began"`
	Time      time.Time `json:"at"`
	Elapsed   int64     `json:"elapsed_ms"`
	Target    int64     `json:"target_ms"`
	Tick      int64     `json:"interval_ms"`
	Adapter   string    `json:"adapter_sha256"`
	Product   string    `json:"product_sha256"`
	Rejected  int       `json:"rejected_mixed"`
	Ambiguous int       `json:"rejected_ambiguous,omitempty"`
	GuardSets int       `json:"guard_sets,omitempty"`
	Two       [2]counts `json:"scenarios"`
}

func controls(r io.Reader) (map[string]*group, error) {
	in := csv.NewReader(r)
	header, e := in.Read()
	if e != nil || len(header) != 16 || header[1] != "digest" || header[8] != "issued" || header[9] != "first_pending" {
		return nil, errors.New("control table schema")
	}
	groups := map[string]*group{}
	for {
		row, e := in.Read()
		if e == io.EOF {
			break
		}
		if e != nil {
			return nil, e
		}
		if row[4] != "按数办理" {
			continue
		}
		key := row[1]
		g := groups[key]
		if g == nil {
			g = &group{name: row[0], hash: key}
			groups[key] = g
		}
		n, e1 := strconv.Atoi(row[2])
		orders, e2 := strconv.Atoi(row[8])
		gap, e3 := strconv.Atoi(row[9])
		if e1 != nil || e2 != nil || e3 != nil || n != len(g.rows)+1 || n > 1024 || g.name != row[0] || gap < 0 || gap > 64 || orders < 0 || orders > gap || (gap > 0) != (orders > 0) || row[10] != "0" || row[11] != "accepted" {
			return nil, errors.New("invalid reference trajectory")
		}
		g.rows = append(g.rows, item{gap, orders})
	}
	if len(groups) == 0 {
		return nil, errors.New("no control rows")
	}
	return groups, nil
}

// Each session pair starts with two list and two detail reads plus a
// second list per visitor off page one. Each write has a matching replay,
// a reference read, and a 404 in the second workspace. New tickets add one
// detail read and one 404. Three closing reads finish the pair.
func expected(g *group, n int) counts {
	t := counts{Roots: min(n, len(g.rows)), Imports: n + 1, Pairs: n}
	for i := 0; i < n; i++ {
		k := i % len(g.rows)
		x := g.rows[k]
		if x.pending > 0 {
			t.WithGap++
		}
		t.Changed += x.pending
		t.Orders += x.issued
		if k >= 6 {
			t.Steps += 2
		}
	}
	t.Writes = t.Orders + n
	t.Missing = t.Writes + t.Orders
	t.Replays = t.Writes
	t.Steps += 11*n + 6*t.Orders
	return t
}

func digest(x string) bool {
	b, e := hex.DecodeString(x)
	return e == nil && len(b) == sha256.Size && x == hex.EncodeToString(b)
}

type result struct {
	first, last point
	hash        string
	sources     [2]*group
}

func (r *result) accept(p point, idx int, base map[string]*group) error {
	switch {
	case idx == 1:
		if p.Phase != "start" || p.Begin.IsZero() || !digest(p.Adapter) || !digest(p.Product) || p.Target < 2000 || p.Target > 86400000 || p.Tick < 1000 || p.Tick > 60000 {
			return errors.New("invalid start")
		}
		r.first = p
		for i, m := range p.Two {
			if !digest(m.Hash) {
				return errors.New("invalid scenario ID")
			}
			ref := base[m.Hash[:16]]
			if ref == nil || len(ref.rows) == 0 || i == 1 && ref == r.sources[0] {
				return errors.New("unknown or repeated profile")
			}
			r.sources[i] = ref
		}
	case r.last.Phase == "start" || r.last.Phase == "running":
		if p.Phase != "running" && p.Phase != "drain" {
			return errors.New("missing active or drain phase")
		}
	case r.last.Phase == "drain":
		if p.Phase != "done" || p.Elapsed-r.last.Elapsed < 5999 {
			return errors.New("missing idle retirement")
		}
	default:
		return errors.New("unexpected record after final")
	}
	f := r.first
	if (f.Ambiguous != 0 && f.Ambiguous != 1) || p.Ambiguous != f.Ambiguous*idx {
		return errors.New("site collision check count changed")
	}
	if (f.GuardSets != 0 && f.GuardSets != 1) || p.GuardSets != f.GuardSets*idx {
		return errors.New("document and equipment control count changed")
	}
	if p.Begin != f.Begin || p.Target != f.Target || p.Tick != f.Tick || p.Adapter != f.Adapter || p.Product != f.Product || p.Rejected != idx || p.Elapsed < 0 || p.Elapsed > p.Target+60000 || p.Two[0].Pairs != p.Two[1].Pairs {
		return errors.New("run identity or control total changed")
	}
	if d := p.Time.Sub(p.Begin).Milliseconds() - p.Elapsed; d < -2000 || d > 2000 {
		return errors.New("inconsistent run clock")
	}
	if idx > 1 && (p.Elapsed < r.last.Elapsed || p.Elapsed-r.last.Elapsed > 185000 || p.Time.Before(r.last.Time)) {
		return errors.New("checkpoint order or gap")
	}
	active := p.Phase == "running"
	finished := p.Phase == "drain" || p.Phase == "done"
	times := int((p.Target + p.Tick - 1) / p.Tick)
	for i, m := range p.Two {
		before := r.last.Two[i]
		if m.Hash != f.Two[i].Hash || m.Pairs < 0 || m.Pairs > times || m.Pairs < before.Pairs || active && m.Pairs <= before.Pairs || idx == 1 && m.Pairs != 0 || finished && (m.Pairs != times || p.Elapsed < p.Target) || m.Pairs > 0 && int64(m.Pairs-1)*p.Tick > p.Elapsed+2 {
			return errors.New("trial count differs from schedule")
		}
		want := expected(r.sources[i], m.Pairs)
		if m.Bytes < before.Bytes || m.Bytes > int64(m.Pairs)*(2<<20) || m.Active < 0 || m.Active > 128 || m.Released < before.Released || m.Released+m.Active != 2*m.Pairs || p.Phase == "done" && m.Active != 0 || (m.Pairs == before.Pairs) != (m.Bytes == before.Bytes) {
			return errors.New("invalid volume or retirement")
		}
		want.Hash, want.Bytes, want.Released, want.Active = m.Hash, m.Bytes, m.Released, m.Active
		if m != want {
			return fmt.Errorf("case totals differ from per-ticket controls in %s", r.sources[i].name)
		}
	}
	r.last = p
	return nil
}

func read(raw []byte, base map[string]*group, partial bool) (result, error) {
	var r result
	if len(raw) < 2 || len(raw) > 2<<20 || raw[len(raw)-1] != '\n' {
		return r, errors.New("incomplete or oversized journal")
	}
	for i, line := range bytes.Split(raw[:len(raw)-1], []byte{'\n'}) {
		var p point
		if e := json.Unmarshal(line, &p); e != nil {
			return r, fmt.Errorf("line %d: malformed journal", i+1)
		}
		again, e := json.Marshal(p)
		if e != nil || !bytes.Equal(again, line) {
			return r, fmt.Errorf("line %d: unexpected or missing fields", i+1)
		}
		if e = r.accept(p, i+1, base); e != nil {
			return r, fmt.Errorf("line %d: %w", i+1, e)
		}
	}
	if !partial && r.last.Phase != "done" {
		return r, errors.New("still running")
	}
	r.hash = fmt.Sprintf("%x", sha256.Sum256(raw))
	return r, nil
}

func check(path string, base map[string]*group, partial bool) (result, error) {
	b, e := os.ReadFile(path)
	if e != nil {
		return result{}, e
	}
	return read(b, base, partial)
}
