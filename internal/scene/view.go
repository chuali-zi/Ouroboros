package scene

import (
	"crypto/sha256"
	"errors"
	"fmt"
)

type Kind string

const (
	Queue     Kind = "queue"
	Followups Kind = "followups"
	Document  Kind = "document"
	Batch     Kind = "batch"
	Ticket    Kind = "ticket"
	Receipt   Kind = "receipt"
	Review    Kind = "review"
)
const PerPage = 6 // exactly three complete batches

var (
	ErrNotFound   = errors.New("record not found")
	ErrInvalid    = errors.New("invalid review")
	ErrConflict   = errors.New("review conflict")
	ErrWriteLimit = errors.New("review limit reached")
	ErrReadOnly   = errors.New("read-only scene")
)

type Request struct {
	Kind     Kind
	ID       string
	Page     int
	Decision string
	Revision int
	Key      string
}

// No user-provided free text is stored. Receipt fields are assembled from
// validated enums and server-generated identifiers only.
type Record struct {
	Root     string `json:"root,omitempty"`
	Round    int    `json:"round,omitempty"`
	Followup string `json:"followup,omitempty"`
	Stop     string `json:"stop,omitempty"`
	Archive  string `json:"archive,omitempty"`
	ID       string `json:"id"`
	Ticket   string `json:"ticket"`
	Batch    string `json:"batch"`
	Decision string `json:"decision"`
	Next     string `json:"next,omitempty"`
	Revision int    `json:"revision"`
	Note     string `json:"note"`
}
type Item struct {
	Root     string `json:"root,omitempty"`
	Round    int    `json:"round,omitempty"`
	Followup string `json:"followup,omitempty"`
	Current  string `json:"current,omitempty"`
	Series   string `json:"series,omitempty"`
	ID       string `json:"id"`
	Label    string `json:"label"`
	Batch    string `json:"batch"`
	Asset    string `json:"asset"`
	Stage    string `json:"stage"`
	Cycle    int    `json:"cycle"`
	State    string `json:"state"`
	Receipt  string `json:"receipt,omitempty"`
	Incoming string `json:"incoming,omitempty"`
}
type Detail struct {
	Archive string `json:"archive,omitempty"`
	Item
	Note      string  `json:"note"`
	Prior     string  `json:"prior,omitempty"`
	Next      string  `json:"next,omitempty"`
	Handover  *Record `json:"handover,omitempty"`
	CanReview bool    `json:"can_review"`
}
type Group struct {
	ID       string `json:"id"`
	Asset    string `json:"asset"`
	Stage    string `json:"stage"`
	Cycle    int    `json:"cycle"`
	Note     string `json:"note"`
	Previous string `json:"previous,omitempty"`
	Next     string `json:"next,omitempty"`
	Items    []Item `json:"items"`
}
type Listing struct {
	Followups bool   `json:"followups,omitempty"`
	Issued    int    `json:"issued,omitempty"`
	Page      int    `json:"page"`
	Pages     int    `json:"pages"`
	Total     int    `json:"total"`
	Items     []Item `json:"items"`
}
type Link struct {
	Rel    string `json:"rel"`
	Href   string `json:"href"`
	Method string `json:"method"`
}
type View struct {
	Inventory        *Inventory `json:"inventory,omitempty"`
	CurrentInventory *Inventory `json:"current_inventory,omitempty"`
	Sheet            *Sheet     `json:"document,omitempty"`
	Kind             Kind       `json:"kind"`
	ID               string     `json:"id"`
	Title            string     `json:"title"`
	Site             string     `json:"site"`
	Revision         int        `json:"revision"`
	Listing          *Listing   `json:"queue,omitempty"`
	Group            *Group     `json:"batch,omitempty"`
	Detail           *Detail    `json:"ticket,omitempty"`
	Record           *Record    `json:"receipt,omitempty"`
	Links            []Link     `json:"links"`
}

// Ledger is the complete mutable state of one session. Callers serialize
// access. An idempotency key is retained only as a fixed-size digest.
type Ledger struct {
	followups []string
	latest    map[string]string
	byTicket  map[string]Record
	keys      map[[32]byte]string
}

func (l *Ledger) Revision() int { return len(l.byTicket) + 1 }
func (l *Ledger) Writes() int   { return len(l.byTicket) }

type Change struct {
	record Record
	key    [32]byte
}

type Result struct {
	View   View
	Change *Change
	Replay bool
}

// Publish only after a successful render and budget check, while holding the
// same session lock used for Prepare.
func (l *Ledger) Publish(c *Change) {
	if c == nil {
		return
	}
	if l.byTicket == nil {
		l.byTicket = make(map[string]Record)
		l.keys = make(map[[32]byte]string)
	}
	l.byTicket[c.record.Ticket] = c.record
	l.keys[c.key] = c.record.Ticket
	if c.record.Followup != "" {
		if l.latest == nil {
			l.latest = map[string]string{}
		}
		l.followups = append(l.followups, c.record.Followup)
		l.latest[c.record.Root] = c.record.Followup
	}
}
func (w *World) item(l *Ledger, i, j int) Item {
	x := Item{ID: w.ticket(i, j), Batch: w.batch(i), Asset: w.asset(i), Stage: w.stage(i).Title, Label: w.stage(i).Checks[j], Cycle: 1 + i/w.StageCount(), State: "pending"}
	if r, ok := l.byTicket[x.ID]; ok {
		x.State = r.Decision
		x.Receipt = r.ID
		x.Followup = r.Followup
		if r.Decision == "recheck" && w.Rounds() > 0 {
			x.Current = l.latest[x.ID]
			x.Series = r.Stop
			if x.Current != "" {
				x.Series = "pending"
				if current, ok := l.byTicket[x.Current]; ok {
					x.Series = current.Stop
				}
			}
		}
	}
	if r, ok := l.byTicket[w.ticket(i-1, j)]; ok {
		x.Incoming = r.ID
	}
	return x
}
func (w *World) base(k Kind, id string, rev int) View {
	// The common list, document and detail views expose at most eight
	// links. Longer, reviewed views grow the slice normally.
	return View{Kind: k, ID: id, Title: w.Title(), Site: w.Site(), Revision: rev, Links: make([]Link, 0, 8)}
}
func (v *View) add(rel, suffix string) {
	v.Links = append(v.Links, Link{rel, "/desk/api" + suffix, "GET"})
}
func (v *View) ref(rel, collection, id string) {
	if id != "" {
		v.add(rel, "/"+collection+"/"+id)
	}
}
func (w *World) receiptView(r Record) View {
	// A receipt describes the revision at commit, including when replayed later.
	v := w.base(Receipt, r.ID, r.Revision)
	v.Record = &r
	origin := r.Ticket
	if r.Round > 0 {
		origin = r.Root
	}
	w.attachInventory(&v, origin, r.Round, "")
	v.ref("self", "receipts", r.ID)
	v.ref("ticket", "tickets", r.Ticket)
	v.ref("batch", "batches", r.Batch)
	v.ref("handover", "tickets", r.Next)
	v.ref("archive", "documents", r.Archive)
	v.ref("followup", "tickets", r.Followup)
	if r.Round > 0 {
		v.ref("root", "tickets", r.Root)
	}
	if r.Round > 0 || r.Followup != "" {
		v.add("followups", "/followups")
	}
	v.add("queue", "")
	return v
}
func (w *World) Pages() int { return (w.Count()*Lanes + PerPage - 1) / PerPage }
func (w *World) listing(l *Ledger, page int) (Result, error) {
	if page < 1 || page > w.Pages() {
		return Result{}, ErrNotFound
	}
	v := w.base(Queue, fmt.Sprintf("Q-%03d", page), l.Revision())
	x := &Listing{Issued: len(l.followups), Page: page, Pages: w.Pages(), Total: w.Count() * Lanes, Items: make([]Item, 0, PerPage)}
	v.Listing = x
	v.add("self", fmt.Sprintf("?page=%d", page))
	start := (page - 1) * PerPage
	for n := start; n < min(x.Total, start+PerPage); n++ {
		i := w.item(l, n/Lanes, n%Lanes)
		x.Items = append(x.Items, i)
		v.ref("ticket", "tickets", i.ID)
		v.ref("current", "tickets", i.Current)
	}
	if len(l.followups) > 0 {
		v.add("followups", "/followups")
	}
	if page > 1 {
		v.add("previous", fmt.Sprintf("?page=%d", page-1))
	}
	if page < x.Pages {
		v.add("next", fmt.Sprintf("?page=%d", page+1))
	}
	return Result{View: v}, nil
}

func (w *World) Prepare(l *Ledger, r Request, maxWrites int) (Result, error) {
	if r.Kind == Queue {
		return w.listing(l, r.Page)
	}
	if r.Kind == Followups {
		return w.followupList(l, r.Page)
	}
	if r.Kind == Document {
		return w.document(l, r.ID)
	}
	if len(r.ID) > 0 && (r.ID[0] == 'F' || r.ID[0] == 'C') {
		return w.followup(l, r, maxWrites)
	}
	loc, ok := w.Ref(r.ID)
	if !ok {
		return Result{}, ErrNotFound
	}
	i, j := loc.Batch, loc.Lane
	v := w.base(r.Kind, r.ID, l.Revision())
	switch r.Kind {
	case Batch:
		if j != -1 {
			return Result{}, ErrNotFound
		}
		x := &Group{ID: r.ID, Asset: w.asset(i), Stage: w.stage(i).Title, Cycle: 1 + i/w.StageCount(), Note: w.stage(i).Note, Previous: w.batch(i - 1), Next: w.batch(i + 1)}
		v.Group = x
		v.ref("self", "batches", r.ID)
		for lane := 0; lane < Lanes; lane++ {
			item := w.item(l, i, lane)
			x.Items = append(x.Items, item)
			v.ref("ticket", "tickets", item.ID)
			v.ref("receipt", "receipts", item.Receipt)
			v.ref("incoming", "receipts", item.Incoming)
			v.ref("current", "tickets", item.Current)
		}
		v.ref("previous", "batches", x.Previous)
		v.ref("next", "batches", x.Next)
	case Ticket:
		if j < 0 || w.ticket(i, j) != r.ID {
			return Result{}, ErrNotFound
		}
		x := &Detail{Item: w.item(l, i, j), Note: w.stage(i).Note, Prior: w.ticket(i-1, j), Next: w.ticket(i+1, j)}
		if prior, ok := l.byTicket[x.Prior]; ok {
			x.Handover = &prior
		}
		x.Archive = w.archive(i, j, 'I')
		v.ref("archive", "documents", x.Archive)
		w.addTicketLinks(&v, l, x, maxWrites)
	case Receipt:
		if j < 0 || w.ids[i].receipts[j] != r.ID {
			return Result{}, ErrNotFound
		}
		record, ok := l.byTicket[w.ticket(i, j)]
		if !ok {
			return Result{}, ErrNotFound
		}
		return Result{View: w.receiptView(record)}, nil
	case Review:
		if j < 0 || w.ticket(i, j) != r.ID {
			return Result{}, ErrNotFound
		}
		return w.review(l, r, i, j, 0, maxWrites)
	default:
		return Result{}, ErrNotFound
	}
	v.add("queue", fmt.Sprintf("?page=%d", 1+(i*Lanes)/PerPage))
	return Result{View: v}, nil
}

func (w *World) review(l *Ledger, r Request, i, j, round, maxWrites int) (Result, error) {
	if maxWrites == 0 {
		return Result{}, ErrReadOnly
	}
	if r.Revision < 1 || (r.Decision != "accepted" && r.Decision != "recheck") || !validKey(r.Key) {
		return Result{}, ErrInvalid
	}
	sum := sha256.Sum256([]byte(r.Key))
	if id, ok := l.keys[sum]; ok {
		old := l.byTicket[id]
		if id != r.ID || old.Decision != r.Decision || old.Revision != r.Revision+1 {
			return Result{}, ErrConflict
		}
		return Result{View: w.receiptView(old), Replay: true}, nil
	}
	if _, ok := l.byTicket[r.ID]; ok || r.Revision != l.Revision() {
		return Result{}, ErrConflict
	}
	if l.Writes() >= maxWrites {
		return Result{}, ErrWriteLimit
	}
	rec := Record{ID: w.ids[i].receipts[j], Ticket: r.ID, Batch: w.batch(i), Decision: r.Decision, Next: w.ticket(i+1, j), Revision: l.Revision() + 1}
	switch {
	case rec.Next == "":
		rec.Note = "本期流程已到末批，结论留存于本批记录。"
	case rec.Decision == "recheck":
		rec.Note = "转入下一批次重新核对，交接记录保留待复测标记。"
	default:
		rec.Note = "本项符合交接要求，下一批次沿用本次复核结论。"
	}
	mode := byte('A')
	if rec.Decision == "recheck" {
		mode = 'F'
	}
	if round == 0 {
		rec.Archive = w.archive(i, j, mode)
	}
	if round > 0 || rec.Decision == "recheck" && w.Rounds() > 0 {
		w.updateSeries(&rec, i, j, round, l.Writes()+1 < maxWrites)
	}
	return Result{View: w.receiptView(rec), Change: &Change{record: rec, key: sum}}, nil
}
func validKey(k string) bool {
	if len(k) < 8 || len(k) > 64 {
		return false
	}
	for _, c := range k {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
