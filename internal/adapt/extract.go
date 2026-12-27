package adapt

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"math/bits"
	"sort"
	"strconv"
	"strings"
)

const (
	MinCases  = 3
	maxPath   = 12
	maxAssets = 16
)

type route [maxPath]uint8

// pattern is the entire interface between the sample reader and renderer.
// There is no field for text, input identifiers, digests, paths, exact row
// counts or timestamps. Values are finite catalog choices, flags and bins.
type pattern struct {
	Sector      uint8
	Basis       uint8
	Assets      uint16
	Stages      route
	Load        uint8
	Shifts      uint8
	Shape       bool
	HasKey      bool
	Partitioned bool
	Omitted     bool
}

const (
	declared = 1 + iota
	headers
	supported
	manual
)

type event [len(library)]uint8

type observation struct {
	types   [len(library)]uint16
	events  map[uint8]event
	invalid bool
	load    uint8
	shifts  uint8
}

type analysis struct {
	key      [32]byte
	cases    map[[sha256.Size]byte]*observation
	heads    [len(library)]uint8
	columns  [fieldCount]bool
	rows     int
	explicit uint8
	hint     uint8
}

func natural(s string, max int) (int, bool) {
	if len(s) < 1 || len(s) > 8 {
		return 0, false
	}
	v, e := strconv.ParseUint(s, 10, 32)
	return int(v), e == nil && v <= uint64(max)
}

func (a *analysis) observe(r record) error {
	if r[industry] != "" {
		n := index.sector[normalized(r[industry])]
		if n == 0 {
			return ErrUnsupported
		}
		if a.explicit != 0 && n != a.explicit {
			return ErrMixed
		}
		a.explicit = n
	}
	for _, value := range []string{r[equipment], r[phase]} {
		if h := strong[normalized(value)]; h != 0 {
			if a.hint != 0 && a.hint != h {
				return ErrMixed
			}
			a.hint = h
		}
	}
	if r[reference] == "" {
		return nil
	}
	// The random key lives only during extraction. Equal case references
	// can be joined in memory; a new import never reuses those handles.
	h := hmac.New(sha256.New, a.key[:])
	_, _ = h.Write([]byte(r[reference]))
	var id [sha256.Size]byte
	h.Sum(id[:0])
	o := a.cases[id]
	if o == nil {
		o = &observation{}
		a.cases[id] = o
	}

	n := normalized(r[equipment])
	for i := range library {
		if k := index.assets[i][n]; k > 0 {
			o.types[i] |= 1 << (k - 1)
		}
	}
	if s := index.shifts[normalized(r[shift])]; s > 0 {
		o.shifts |= 1 << (s - 1)
	}
	if n, ok := natural(r[attachments], 1000000); ok {
		bin := uint8(1)
		if n > 4 {
			bin = 2
		}
		if n > 12 {
			bin = 3
		}
		o.load |= 1 << (bin - 1)
	}
	if r[phase] == "" && r[sequence] == "" {
		return nil
	}
	pos, ok := natural(r[sequence], 255)
	if r[phase] == "" || !ok || pos == 0 {
		o.invalid = true
		return nil
	}
	if o.invalid {
		return nil
	}
	if o.events == nil {
		o.events = map[uint8]event{}
	}
	k := uint8(pos)
	var ev event
	v := normalized(r[phase])
	for i := range library {
		ev[i] = index.steps[i][v]
	}
	if prev, exists := o.events[k]; exists && prev != ev {
		o.invalid = true
		return nil
	}
	o.events[k] = ev
	if len(o.events) > maxPath {
		o.invalid = true
	}
	return nil
}

func (o *observation) path(d int) route {
	if o.invalid || len(o.events) < 3 {
		return route{}
	}
	var ordered []int
	for pos := range o.events {
		ordered = append(ordered, int(pos))
	}
	sort.Ints(ordered)
	var p route
	var seen uint16
	for j, k := range ordered {
		stageID := o.events[uint8(k)][d]
		if stageID == 0 || seen&(1<<(stageID-1)) != 0 {
			return route{}
		}
		p[j] = stageID
		seen |= 1 << (stageID - 1)
	}
	if p[0] != 1 || int(p[len(ordered)-1]) != len(library[d].steps) {
		return route{}
	}
	return p
}

func (a *analysis) summarize(d int) pattern {
	p := pattern{Sector: uint8(d + 1), Shape: a.rows == 0, HasKey: a.columns[reference]}
	paths := map[route]int{}
	var types [maxAssets]int
	var loads, shifts [3]int
	for _, o := range a.cases {
		for i := range types {
			if o.types[d]&(1<<i) != 0 {
				types[i]++
			}
		}
		for i := range shifts {
			if o.shifts&(1<<i) != 0 {
				shifts[i]++
			}
			// Inconsistent counts for a single case are not a vote.
			if o.load == 1<<i {
				loads[i]++
			}
		}
		if v := o.path(d); v != (route{}) {
			paths[v]++
		}
	}
	// All distinct cases stay in the denominator. At most one route or
	// attachment-size bin can meet both conditions, regardless of map order.
	clearMajority := func(n int) bool { return n >= MinCases && 3*n >= 2*len(a.cases) }
	for v, n := range paths {
		if clearMajority(n) {
			p.Stages = v
		}
	}
	for i, n := range types {
		if n >= MinCases {
			p.Assets |= 1 << i
		}
	}
	for i, n := range loads {
		if clearMajority(n) {
			p.Load = uint8(i + 1)
		}
	}
	for _, n := range shifts {
		if n >= MinCases {
			p.Shifts++
		}
	}
	if p.Shifts < 2 {
		p.Shifts = 0
	}
	return p
}

type Options struct {
	Sector  string
	Variant int
}

func (a *analysis) choose(request string) (pattern, error) {
	selected := a.explicit
	for i, h := range a.heads {
		if h == 0 {
			continue
		}
		if selected != 0 && selected != uint8(i+1) {
			return pattern{}, ErrMixed
		}
		selected = uint8(i + 1)
	}
	if a.hint != 0 {
		if selected != 0 && selected != a.hint {
			return pattern{}, ErrMixed
		}
		selected = a.hint
	}
	forced := request != "" && request != "auto"
	if forced {
		n := index.sector[normalized(request)]
		if n == 0 {
			return pattern{}, ErrOption
		}
		if selected != 0 && selected != n {
			return pattern{}, ErrMixed
		}
		selected = n
	}
	if selected == 0 {
		return pattern{}, ErrWeak
	}
	i := int(selected - 1)
	p := a.summarize(i)
	switch {
	case a.explicit != 0:
		p.Basis = declared
	case bits.OnesCount8(a.heads[i]) >= 2:
		p.Basis = headers
	case (a.heads[i] != 0 || a.hint != 0) && (p.Assets != 0 || p.Stages != (route{})):
		p.Basis = supported
	case forced && (a.heads[i] != 0 || a.columns[phase] || a.columns[equipment] || a.columns[reference]):
		p.Basis = manual
	default:
		return pattern{}, ErrWeak
	}
	return p, nil
}

// AnalyzeAll creates one template per supported workflow, never crossing
// industry boundaries. The only retained values are finite categories.
func AnalyzeAll(raw []byte, sector string) ([]Template, error) {
	var a analysis
	a.cases = make(map[[32]byte]*observation)
	if _, e := rand.Read(a.key[:]); e != nil {
		return nil, ErrInternal
	}
	defer clear(a.key[:])
	if e := a.read(raw); e != nil {
		return nil, e
	}
	p, e := a.choose(strings.TrimSpace(sector))
	if e != nil {
		return nil, e
	}
	return a.groups(p)
}

func extract(raw []byte, opts Options) (pattern, error) {
	all, e := AnalyzeAll(raw, opts.Sector)
	if e != nil {
		return pattern{}, e
	}
	if len(all) != 1 {
		return pattern{}, ErrMultiple
	}
	return all[0].values, nil
}
