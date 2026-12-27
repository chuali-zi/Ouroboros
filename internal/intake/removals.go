package intake

import (
	"maps"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
)

// Never sample a subset of different order shapes in a safety check.
const maxShapes = 32

// The shape is the exact evidence used by project, after sorting and
// category resolution. No timestamps, original numbers, partitions, names,
// or derived identifiers are used. Array equality is collision-free.
type shape struct {
	object string
	steps  [8]struct{ stage, load, shift string }
}

func (o *order) shape() (shape, bool) {
	var s shape
	if len(o.events) > len(s.steps) {
		return shape{}, false
	}
	s.object = o.object
	for i, v := range o.events {
		s.steps[i].stage, s.steps[i].load, s.steps[i].shift = v.stage, v.load, v.shift
	}
	return s, true
}

// CheckRemovals is for a previously accepted, complete event history.
// It receives only local numbers and controlled categories. A fresh
// shallow copy keeps the original keys and validated records immutable.
//
// Two identical shapes contribute identical normalized events. Removing
// either member leaves the same multiset up to a bijection of temporary
// integers. The common adapter is invariant to that bijection and input
// order. One representative per shape is thus exhaustive. If the work
// bound would be exceeded, return false without calling visit at all.
func (h *History) CheckRemovals(visit func([]adapt.Template, error) error) (bool, error) {
	if h == nil || h.quality != (Quality{}) || len(h.batch.orders) < 2 || visit == nil {
		return false, adapt.ErrOption
	}
	b := batch{domain: h.batch.domain, orders: maps.Clone(h.batch.orders)}
	representatives := make(map[shape]key)
	for k, o := range b.orders {
		s, ok := o.shape()
		if !ok {
			return false, nil
		}
		representatives[s] = k
		if len(representatives) > maxShapes {
			return false, nil
		}
	}
	// Validation and quality are per-order. Removing a whole valid order
	// cannot introduce a missing or conflicting value on another order.
	for _, k := range representatives {
		saved := b.orders[k]
		delete(b.orders, k)
		items, e := b.project()
		b.orders[k] = saved
		if err := visit(items, e); err != nil {
			return false, err
		}
	}
	return true, nil
}
