// Package stock implements a closed four-station container circuit for the
// offline relay preview. A Book belongs to one visitor and has one owner.
// There is no clock, I/O, goroutine or dependency on an experiment runner.
package stock

import "errors"

const (
	Stations = 4
	Total    = 64
	Window   = 8
	MaxSteps = 1_000_000
)

type Counts [Stations]uint8

func Opening() Counts { return Counts{28, 16, 12, 8} }
func Batches() Counts { return Counts{7, 5, 6, 4} }

func (s Counts) Available() Counts {
	limits := Batches()
	for i := range limits {
		limits[i] = min(limits[i], s[i])
	}
	return limits
}

type Order struct {
	Step  uint32 `json:"step"`
	From  uint8  `json:"from"`
	Units uint8  `json:"units"`
}

// Receipt stores only the balance after a successful transfer. The source,
// destination and amount are sufficient to reconstruct the previous balance.
type Receipt struct {
	Order
	After Counts `json:"after"`
}

func (r Receipt) Before() Counts {
	s := r.After
	s[r.From] += r.Units
	s[(r.From+1)%Stations] -= r.Units
	return s
}

type Status string

const (
	Ready    Status = "ready"
	Applied  Status = "applied"
	Replay   Status = "replay"
	Found    Status = "found"
	Stopped  Status = "stopped"
	Full     Status = "full"
	Expired  Status = "expired"
	Conflict Status = "conflict"
	Missing  Status = "missing"
	Invalid  Status = "invalid"
)

type Book struct {
	step, limit, returns uint32
	stock                Counts
	recent               [Window]Receipt
	stopped              bool
}

func New(limit uint32) (Book, error) {
	if limit < 1 || limit > MaxSteps {
		return Book{}, errors.New("limit must be in 1..1000000")
	}
	return Book{limit: limit, stock: Opening()}, nil
}

type View struct {
	Step    uint32 `json:"step"`
	Limit   uint32 `json:"limit"`
	Returns uint32 `json:"returns"`
	Stock   Counts `json:"stock"`
	Phase   Status `json:"phase"`
}

func (b *Book) phase() Status {
	switch {
	case b.step >= b.limit:
		return Full
	case b.stopped:
		return Stopped
	default:
		return Ready
	}
}

func (b *Book) View() View {
	return View{Step: b.step, Limit: b.limit, Returns: b.returns, Stock: b.stock, Phase: b.phase()}
}

// Stop retires the current book for new work. It remains possible to
// inspect and re-read an existing receipt. Reopening requires a new Book.
func (b *Book) Stop() Status {
	if b.step < b.limit {
		b.stopped = true
	}
	return b.phase()
}

func (b *Book) Get(step uint32) (Receipt, Status) {
	if step == 0 || step > b.step {
		return Receipt{}, Missing
	}
	if b.step-step >= Window {
		return Receipt{}, Expired
	}
	return b.recent[(step-1)%Window], Found
}

// Move accepts exactly the next step. A retry is resolved before checking
// current availability, since the original transfer can empty a station.
func (b *Book) Move(o Order) (Receipt, Status) {
	if o.Step == 0 || o.From >= Stations || o.Units == 0 || o.Units > Batches()[o.From] {
		return Receipt{}, Invalid
	}
	if o.Step <= b.step {
		r, code := b.Get(o.Step)
		if code != Found {
			return Receipt{}, code
		}
		if r.Order != o {
			return Receipt{}, Conflict
		}
		return r, Replay
	}
	if phase := b.phase(); phase != Ready {
		return Receipt{}, phase
	}
	if o.Step != b.step+1 {
		return Receipt{}, Conflict
	}
	if o.Units > b.stock[o.From] {
		return Receipt{}, Invalid
	}
	b.stock[o.From] -= o.Units
	b.stock[(o.From+1)%Stations] += o.Units
	b.step = o.Step
	if b.stock == Opening() {
		b.returns++
	}
	r := Receipt{Order: o, After: b.stock}
	b.recent[(o.Step-1)%Window] = r
	return r, Applied
}
