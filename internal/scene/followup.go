package scene

import (
	"errors"
	"fmt"
	"strconv"
)

// FollowupRules describe how the last decision creates an additional unit
// of work for this session. No followup is reachable by ID before commit.
type FollowupRules struct {
	Rounds int     `json:"rounds"`
	Checks []Check `json:"checks"`
}
type Check struct {
	Label string `json:"label"`
	Note  string `json:"note"`
}

func (p *FollowupRules) validate() error {
	if p == nil {
		return nil
	}
	if p.Rounds < 1 || p.Rounds > 64 || len(p.Checks) < 1 || len(p.Checks) > 12 {
		return errors.New("followup requires 1..64 rounds and 1..12 checks")
	}
	seen := map[string]bool{}
	for _, c := range p.Checks {
		if !validText(c.Label, 48) || !validText(c.Note, 120) || seen[c.Label] {
			return errors.New("invalid or duplicate followup check")
		}
		seen[c.Label] = true
	}
	return nil
}
func (w *World) Rounds() int {
	if w.profile.Followup == nil {
		return 0
	}
	return w.profile.Followup.Rounds
}
func followID(prefix byte, i, j, n int) string {
	return fmt.Sprintf("%c-%04d%02d", prefix, i*Lanes+j+1, n)
}
func (w *World) parseFollow(id string) (i, j, n int, valid bool) {
	if len(id) != 8 || id[1] != '-' || (id[0] != 'F' && id[0] != 'C') {
		return
	}
	k, e := strconv.Atoi(id[2:6])
	n, f := strconv.Atoi(id[6:])
	if e != nil || f != nil || k < 1 || k > w.Count()*Lanes || n < 1 || n > w.Rounds() {
		return
	}
	i, j = (k-1)/Lanes, (k-1)%Lanes
	valid = id == followID(id[0], i, j, n)
	return
}

// A successful decision yields at most one child. The receipt is historical:
// its links never drift when later reviews advance the chain.
func (w *World) updateSeries(r *Record, i, j, n int, canContinue bool) {
	r.Root = w.ticket(i, j)
	r.Round = n
	if n != 0 {
		r.ID = followID('C', i, j, n)
		r.Next = ""
	}
	switch {
	case r.Decision == "accepted":
		r.Stop = "accepted"
		r.Note = "复测通过，结果已回填至原工单。本项复测结束。"
	case n >= w.Rounds():
		r.Stop = "round_limit"
		r.Note = "已完成本期规定的复测轮次。保留待核对结论，不再派发新单。"
	case !canContinue:
		r.Stop = "write_limit"
		r.Note = "本工作区登记额度已用完。保留本次结论，不再派发新单。"
	default:
		r.Followup = followID('F', i, j, n+1)
		r.Note = fmt.Sprintf("复测要求已登记，生成第 %d 次复测单。原单保留历次记录。", n+1)
	}
}
func (w *World) addTicketLinks(v *View, l *Ledger, x *Detail, maxWrites int) {
	x.CanReview = x.State == "pending" && l.Writes() < maxWrites
	v.Detail = x
	origin := x.ID
	if x.Round > 0 {
		origin = x.Root
	}
	w.attachInventory(v, origin, x.Round, x.Current)
	v.ref("self", "tickets", x.ID)
	v.ref("batch", "batches", x.Batch)
	v.ref("receipt", "receipts", x.Receipt)
	v.ref("incoming", "receipts", x.Incoming)
	v.ref("prior", "tickets", x.Prior)
	v.ref("next", "tickets", x.Next)
	v.ref("followup", "tickets", x.Followup)
	v.ref("root", "tickets", x.Root)
	v.ref("current", "tickets", x.Current)
	if x.Round > 0 || x.Current != "" {
		v.add("followups", "/followups")
	}
	if x.CanReview {
		v.Links = append(v.Links, Link{"review", "/desk/api/tickets/" + x.ID + "/review", "POST"})
	}
}
func (w *World) followupDetail(l *Ledger, i, j, n int) (*Detail, bool) {
	root := w.ticket(i, j)
	prior := root
	if n > 1 {
		prior = followID('F', i, j, n-1)
	}
	entry, found := l.byTicket[prior]
	id := followID('F', i, j, n)
	if !found || entry.Followup != id {
		return nil, false
	}
	rules := w.profile.Followup
	check := rules.Checks[(n-1)%len(rules.Checks)]
	x := Item{ID: id, Root: root, Round: n, Label: check.Label, Batch: w.batch(i), Asset: w.asset(i), Stage: "专项复测", Cycle: 1 + i/w.StageCount(), Incoming: entry.ID, State: "pending"}
	if r, ok := l.byTicket[id]; ok {
		x.Receipt = r.ID
		x.State = r.Decision
		x.Followup = r.Followup
	}
	return &Detail{Item: x, Prior: prior, Handover: &entry, Note: check.Note}, true
}
func (w *World) followup(l *Ledger, r Request, maxWrites int) (Result, error) {
	i, j, n, ok := w.parseFollow(r.ID)
	if !ok {
		return Result{}, ErrNotFound
	}
	if r.Kind == Receipt && r.ID[0] == 'C' {
		rec, found := l.byTicket[followID('F', i, j, n)]
		if !found || rec.ID != r.ID {
			return Result{}, ErrNotFound
		}
		return Result{View: w.receiptView(rec)}, nil
	}
	if r.ID[0] != 'F' || (r.Kind != Ticket && r.Kind != Review) {
		return Result{}, ErrNotFound
	}
	x, ok := w.followupDetail(l, i, j, n)
	if !ok {
		return Result{}, ErrNotFound
	}
	if r.Kind == Review {
		return w.review(l, r, i, j, n, maxWrites)
	}
	v := w.base(Ticket, r.ID, l.Revision())
	w.addTicketLinks(&v, l, x, maxWrites)
	v.add("queue", fmt.Sprintf("?page=%d", 1+(i*Lanes)/PerPage))
	return Result{View: v}, nil
}
func (w *World) followupList(l *Ledger, page int) (Result, error) {
	total := len(l.followups)
	pages := (total + PerPage - 1) / PerPage
	if page < 1 || page > pages {
		return Result{}, ErrNotFound
	}
	v := w.base(Followups, fmt.Sprintf("L-%03d", page), l.Revision())
	v.Listing = &Listing{Followups: true, Issued: total, Page: page, Pages: pages, Total: total, Items: make([]Item, 0, PerPage)}
	v.add("self", fmt.Sprintf("/followups?page=%d", page))
	start := (page - 1) * PerPage
	for _, ref := range l.followups[start:min(total, start+PerPage)] {
		i, j, n, ok := w.parseFollow(ref)
		if !ok {
			return Result{}, ErrNotFound
		}
		t, found := w.followupDetail(l, i, j, n)
		if !found {
			return Result{}, ErrNotFound
		}
		v.Listing.Items = append(v.Listing.Items, t.Item)
		v.ref("ticket", "tickets", t.ID)
	}
	if page > 1 {
		v.add("previous", fmt.Sprintf("/followups?page=%d", page-1))
	}
	if page < pages {
		v.add("next", fmt.Sprintf("/followups?page=%d", page+1))
	}
	v.add("queue", "")
	return Result{View: v}, nil
}
