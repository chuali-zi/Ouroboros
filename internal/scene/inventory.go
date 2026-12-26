package scene

import "errors"

// InventoryRules define one bounded reconciliation over the initial archive.
// Each issued followup represents a new count. Reading or retrying never
// advances the count. A decision remains distinct from the measured result.
type InventoryRules struct {
	MaxPending int `json:"max_pending"`
	PerCheck   int `json:"per_check"`
}

func (r *InventoryRules) validate(p Profile) error {
	if r == nil {
		return nil
	}
	if p.Trail == nil || p.Followup == nil || r.MaxPending < 1 || r.MaxPending > 64 || r.PerCheck < 1 || r.PerCheck > r.MaxPending {
		return errors.New("inventory requires trail, followup and 1 <= per_check <= max_pending <= 64")
	}
	return nil
}

type Inventory struct {
	Source    string `json:"source"`
	Reference string `json:"reference"`
	Hop       int    `json:"hop"`
	Round     int    `json:"round"`
	Listed    int    `json:"listed"`
	Counted   int    `json:"counted"`
	Gained    int    `json:"gained"`
	Pending   int    `json:"pending"`
}

// Reconstruction is constant-time and refers to the immutable initial
// transfer. A followup is checked for membership before calling this method.
func (w *World) inventory(i, j, round int) *Inventory {
	rules := w.profile.Inventory
	if rules == nil {
		return nil
	}
	index := i*Lanes + j + 1
	const refDomain, gapDomain = 0x524546, 0x474150 // REF, GAP
	hop := 1 + int(w.mix(refDomain, index)%uint32(w.Depth()))
	ref := cursor{index, hop, 'I', 'T'}
	listed := w.attachments(ref.domain(), hop)
	missing := min(listed, int(w.mix(gapDomain, index)%uint32(rules.MaxPending+1)))
	pending := max(0, missing-round*rules.PerCheck)
	gained := max(0, missing-max(0, round-1)*rules.PerCheck) - pending
	return &Inventory{Source: w.ticket(i, j), Reference: ref.id(), Hop: hop, Round: round, Listed: listed, Counted: listed - pending, Gained: gained, Pending: pending}
}

func (w *World) attachInventory(v *View, origin string, round int, current string) {
	if w.profile.Inventory == nil {
		return
	}
	loc, ok := w.Ref(origin)
	if !ok || loc.Lane < 0 {
		return
	}
	v.Inventory = w.inventory(loc.Batch, loc.Lane, round)
	v.ref("inventory", "documents", v.Inventory.Reference)
	if current != "" {
		if i, j, n, valid := w.parseFollow(current); valid && i == loc.Batch && j == loc.Lane {
			v.CurrentInventory = w.inventory(i, j, n)
		}
	}
}
