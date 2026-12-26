package engine

import "github.com/chuali-zi/Ouroboros/internal/scene"

// Observe only a newly committed decision. A retry is accounted separately.
// A terminal review can resolve a series without constituting a return visit.
func (s *Store) observeDecision(m *Summary, e *Event, r *scene.Record) {
	e.Root = r.Root
	e.Round = r.Round
	e.Issued = r.Followup
	e.Stop = r.Stop
	e.Terminal = r.Next == "" && r.Followup == ""
	switch {
	case r.Followup != "":
		m.Issued++
		s.total.Issued++
		m.Longest = max(m.Longest, r.Round+1)
		s.total.Longest = max(s.total.Longest, m.Longest)
	case r.Stop == "accepted":
		m.Resolved++
		s.total.Resolved++
	case r.Stop != "":
		m.Halted++
		s.total.Halted++
	}
}
