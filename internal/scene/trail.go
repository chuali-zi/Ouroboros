package scene

import (
	"errors"
	"fmt"
	"strconv"
)

// TrailRules describe a cyclic handover pattern. Depth ends a chain even if
// the visitor never writes or returns to the original ticket.
type TrailRules struct {
	Depth    int      `json:"depth"`
	Stations []string `json:"stations"`
}

func (t *TrailRules) validate() error {
	if t == nil {
		return nil
	}
	if t.Depth < 2 || t.Depth > 64 || len(t.Stations) < 2 || len(t.Stations) > 12 {
		return errors.New("trail requires 2..64 handovers and 2..12 stations")
	}
	seen := map[string]bool{}
	for _, s := range t.Stations {
		if seen[s] || !validText(s, 24) {
			return errors.New("invalid or duplicate station")
		}
		seen[s] = true
	}
	return nil
}
func (w *World) Depth() int {
	if w.profile.Trail == nil {
		return 0
	}
	return w.profile.Trail.Depth
}

// Sheet describes one projection of a transfer. The transfer and its
// verification refer to the same facts. Every subsequent transfer must reuse
// both the prior reference and its final attachment count.
type Sheet struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Ticket   string `json:"ticket"`
	Batch    string `json:"batch"`
	Receipt  string `json:"receipt,omitempty"`
	Asset    string `json:"asset"`
	Subject  string `json:"subject"`
	Hop      int    `json:"hop"`
	Sender   string `json:"sender"`
	Receiver string `json:"receiver"`
	Input    string `json:"input"`
	Output   string `json:"output"`
	Before   int    `json:"before"`
	Added    int    `json:"added"`
	After    int    `json:"after"`
	Peer     string `json:"peer"`
	Prior    string `json:"prior,omitempty"`
	Next     string `json:"next,omitempty"`
}
type cursor struct {
	index, hop int
	mode, kind byte
}

func (c cursor) domain() int { return c.index*256 + int(c.mode) }

// Both the handover and its inventory projection use this total.
func (w *World) attachments(domain, hop int) int {
	base := 3 + int(w.mix(domain, 0)%5)
	return base + hop*2 + int(w.mix(domain, hop+1)&1)
}

func (c cursor) id() string {
	return fmt.Sprintf("D-%04d%c%02d%c", c.index, c.mode, c.hop, c.kind)
}
func (w *World) archive(i, j int, mode byte) string {
	if w.Depth() == 0 {
		return ""
	}
	return cursor{i*Lanes + j + 1, 1, mode, 'T'}.id()
}
func (w *World) parseDoc(id string) (cursor, bool) {
	if w.Depth() == 0 || len(id) != 10 || id[:2] != "D-" {
		return cursor{}, false
	}
	idx, e := strconv.Atoi(id[2:6])
	hop, f := strconv.Atoi(id[7:9])
	c := cursor{idx, hop, id[6], id[9]}
	if e != nil || f != nil || idx < 1 || idx > w.Count()*Lanes || hop < 1 || hop > w.Depth() || (c.kind != 'T' && c.kind != 'V') || (c.mode != 'I' && c.mode != 'A' && c.mode != 'F') || c.id() != id {
		return cursor{}, false
	}
	return c, true
}
func (w *World) document(l *Ledger, id string) (Result, error) {
	c, ok := w.parseDoc(id)
	if !ok {
		return Result{}, ErrNotFound
	}
	i, j := (c.index-1)/Lanes, (c.index-1)%Lanes
	t := w.ticket(i, j)
	d := &Sheet{ID: id, Ticket: t, Asset: w.asset(i), Batch: w.batch(i), Hop: c.hop}
	// I exists in the read-only world. A and F are new, mutually exclusive
	// branches and require the corresponding committed decision in this session.
	root := t
	if c.mode != 'I' {
		record, found := l.byTicket[t]
		if !found || record.Archive != w.archive(i, j, c.mode) {
			return Result{}, ErrNotFound
		}
		root = record.ID
		d.Receipt = root
	}
	switch c.mode {
	case 'I':
		d.Subject = "随单资料"
	case 'A':
		d.Subject = "复核归档"
	case 'F':
		d.Subject = "复测补件"
	}
	if c.kind == 'T' {
		d.Type = "transfer"
		d.Peer = cursor{c.index, c.hop, c.mode, 'V'}.id()
	} else {
		d.Type = "verification"
		d.Peer = cursor{c.index, c.hop, c.mode, 'T'}.id()
	}
	// O(1) reconstruction at any depth. No document map or recursive queries.
	// The +/- 1 phase term means each transfer adds exactly 1, 2 or 3 items.
	domain := c.domain()
	d.Before = w.attachments(domain, c.hop-1)
	d.After = w.attachments(domain, c.hop)
	d.Added = d.After - d.Before
	stations := w.profile.Trail.Stations
	offset := int(w.mix(domain, 99) % uint32(len(stations)))
	d.Sender = stations[(offset+c.hop-1)%len(stations)]
	d.Receiver = stations[(offset+c.hop)%len(stations)]
	ref := func(h int) string { return fmt.Sprintf("H-%04d%c%02d", c.index, c.mode, h) }
	d.Input = root
	if c.hop > 1 {
		d.Prior = cursor{c.index, c.hop - 1, c.mode, 'T'}.id()
		d.Input = ref(c.hop - 1)
	}
	d.Output = ref(c.hop)
	if c.hop < w.Depth() {
		d.Next = cursor{c.index, c.hop + 1, c.mode, 'T'}.id()
	}
	v := w.base(Document, id, l.Revision())
	v.Sheet = d
	v.ref("self", "documents", id)
	v.ref("peer", "documents", d.Peer)
	v.ref("prior", "documents", d.Prior)
	v.ref("next", "documents", d.Next)
	v.ref("ticket", "tickets", t)
	v.ref("receipt", "receipts", d.Receipt)
	v.ref("batch", "batches", d.Batch)
	v.add("queue", fmt.Sprintf("?page=%d", 1+(i*Lanes)/PerPage))
	return Result{View: v}, nil
}
