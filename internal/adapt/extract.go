package adapt

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"hash"
	"math/bits"
	"slices"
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
	Sector           uint8
	Basis            uint8
	Assets           uint16
	Stages           route
	Load             uint8
	Shifts           uint8
	Shape            bool
	HasKey           bool
	Partitioned      bool
	Omitted          bool
	Unlinked         bool
	IncompleteAssets bool
}

const (
	declared = 1 + iota
	headers
	supported
	manual
)

type event [len(library)]uint8

type observation struct {
	kind    uint8
	unknown [len(library)]bool
	sites   map[uint8][sha256.Size]byte
	types   [len(library)]uint16
	paths   [len(library)]route
	events  map[uint8]event
	invalid bool
	load    uint8
	shifts  uint8
}

type analysis struct {
	missingPartition bool
	handles          hash.Hash
	cases            map[[sha256.Size]byte]*observation
	heads            [len(library)]uint8
	columns          [fieldCount]bool
	rows             int
	unlinked         bool
	explicit         uint8
	hint             uint8
}

func natural(s string, max int) (int, bool) {
	if len(s) < 1 || len(s) > 8 {
		return 0, false
	}
	v, e := strconv.ParseUint(s, 10, 32)
	return int(v), e == nil && v <= uint64(max)
}

func (a *analysis) observe(r record, fields []binding, values []string) error {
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
		a.unlinked = true
		return nil
	}
	o, err := a.join(r, fields, values)
	if err != nil {
		return err
	}

	n := normalized(r[equipment])
	for i := range library {
		if k := index.assets[i][n]; k > 0 {
			o.types[i] |= 1 << (k - 1)
		} else if r[equipment] != "" {
			o.unknown[i] = true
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
	if prev, exists := o.events[k]; exists {
		// A generic synonym may belong to several domains. Duplicated
		// imports must agree on the stage within a domain, not on its
		// spelling or the set of unrelated domains that also use it.
		for i := range ev {
			if ev[i] != prev[i] {
				ev[i] = 0
			}
		}
	}
	o.events[k] = ev
	if len(o.events) > maxPath {
		o.invalid = true
	}
	return nil
}

// Inventory all domains before choosing one. Computing each order once is
// important for the 4,096-row case and keeps grouping and validation aligned.
type support struct {
	byPath  map[route]int
	covered int
}

func (a *analysis) routes() [len(library)]support {
	var out [len(library)]support
	for _, o := range a.cases {
		if o.invalid || len(o.events) < 3 || len(o.events) > maxPath {
			continue
		}
		var keys [maxPath]uint8
		ordered := keys[:0]
		for pos := range o.events {
			ordered = append(ordered, pos)
		}
		slices.Sort(ordered)
		first, last := o.events[ordered[0]], o.events[ordered[len(ordered)-1]]
		for d := range library {
			if first[d] != 1 || int(last[d]) != len(library[d].steps) {
				continue
			}
			var path route
			var seen uint16
			for i, k := range ordered {
				stageID := o.events[k][d]
				if stageID == 0 || seen&(1<<(stageID-1)) != 0 {
					path = route{}
					break
				}
				path[i] = stageID
				seen |= 1 << (stageID - 1)
			}
			if path != (route{}) {
				o.paths[d] = path
				if out[d].byPath == nil {
					out[d].byPath = make(map[route]int)
				}
				out[d].byPath[path]++
			}
		}
	}
	for d, stats := range out {
		for _, n := range stats.byPath {
			if n >= MinCases {
				out[d].covered += n
			}
		}
	}
	return out
}

func (a *analysis) summarize(d int) pattern {
	p := pattern{Sector: uint8(d + 1), Shape: a.rows == 0, HasKey: a.columns[reference], Unlinked: a.unlinked && a.columns[reference]}
	var types [maxAssets]int
	var allLoads, loads, shifts [3]int
	var eligible int
	for _, o := range a.cases {
		for i := range allLoads {
			if o.load == 1<<i {
				allLoads[i]++
			}
		}
		if o.unknown[d] {
			continue
		}
		for i := range types {
			if o.types[d]&(1<<i) != 0 {
				types[i]++
			}
		}
	}
	for i, n := range types {
		if n >= MinCases {
			p.Assets |= 1 << i
		}
	}
	// A workflow-wide load bin must be independently supported by the
	// displayed equipment. Suppressed classes can never confer a bin
	// missing from, or insufficiently supported by, those objects.
	// With a generic object there is no class-specific claim, so retain the
	// workflow-wide bins and the explicit generic-object review warning.
	for _, o := range a.cases {
		if p.Assets != 0 && (o.unknown[d] || o.types[d] == 0 || o.types[d]&^p.Assets != 0) {
			p.IncompleteAssets = true
			continue
		}
		eligible++
		for i := range shifts {
			if o.shifts&(1<<i) != 0 {
				shifts[i]++
			}
			// Inconsistent counts for a single case are not a vote.
			if o.load == 1<<i {
				loads[i]++
			}
		}
	}
	// Require >= 3 independent votes and >= 2/3 of each population.
	// Missing and inconsistent counts remain in their denominators.
	for i, n := range loads {
		if n >= MinCases && 3*n >= 2*eligible && 3*allLoads[i] >= 2*len(a.cases) {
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

func (a *analysis) choose(request string, evidence [len(library)]support) (pattern, error) {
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
	// Three different orders with the same complete path count as
	// contradictory evidence even if that path is a minority, or the
	// operator manually chose a different industry. A path alone without
	// an independent cue is not an automatic positive identification.
	var inferred uint8
	for d, e := range evidence {
		if e.covered == 0 {
			continue
		}
		n := uint8(d + 1)
		if (selected != 0 && selected != n) || (inferred != 0 && inferred != n) {
			return pattern{}, ErrMixed
		}
		inferred = n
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
	case (a.heads[i] != 0 || a.hint != 0) && (p.Assets != 0 || evidence[i].covered > 0 && 3*evidence[i].covered >= 2*len(a.cases)):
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
	var key [32]byte
	if _, e := rand.Read(key[:]); e != nil {
		return nil, ErrInternal
	}
	a.handles = hmac.New(sha256.New, key[:])
	clear(key[:])
	if e := a.read(raw); e != nil {
		return nil, e
	}
	a.handles = nil
	// A JSON row can declare the partition after earlier rows have
	// already been consumed. Check the whole table before counting cases.
	if a.columns[partition] && a.missingPartition {
		return nil, ErrPartition
	}
	evidence := a.routes()
	p, e := a.choose(strings.TrimSpace(sector), evidence)
	if e != nil {
		return nil, e
	}
	return a.groups(p, evidence[p.Sector-1])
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
