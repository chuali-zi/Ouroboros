package adapt

import "math/bits"

// splitEquipment only runs on the cases of one complete, supported path.
// Multiple objects alone do not imply different work. Split only when two
// distinct object classes have independently supported, different loads.
// Return nil when the original pooled pattern should be kept.
func (a *analysis) splitEquipment(p pattern) ([]pattern, error) {
	if bits.OnesCount16(p.Assets) < 2 {
		return nil, nil
	}
	d := int(p.Sector) - 1
	var groups [maxAssets]*analysis
	incomplete := false
	for id, o := range a.cases {
		mask := o.types[d]
		if o.unknown[d] || bits.OnesCount16(mask) != 1 {
			// Neither missing nor multi-object cases can cast a vote for
			// one class here. Never copy one order into two groups.
			incomplete = true
			continue
		}
		i := bits.TrailingZeros16(mask)
		if groups[i] == nil {
			groups[i] = &analysis{cases: make(map[[32]byte]*observation)}
		}
		groups[i].cases[id] = o
	}

	var loads uint8
	var out []pattern
	for _, g := range groups { // catalog order, independent of case IDs and volume
		if g == nil {
			continue
		}
		// The same thresholds as the parent apply within each object
		// class. All of its orders count in the load denominator.
		q := g.summarize(d)
		if q.Assets == 0 || q.Load == 0 {
			incomplete = true
			continue
		}
		loads |= 1 << (q.Load - 1)
		child := p
		child.Assets, child.Load, child.Shifts = q.Assets, q.Load, q.Shifts
		out = append(out, child)
	}
	if bits.OnesCount8(loads) < 2 {
		return nil, nil
	}
	if incomplete {
		// A rare third class cannot force known distinct classes back
		// into one workflow. Fail before publishing any templates.
		return nil, ErrFragmented
	}
	return out, nil
}
