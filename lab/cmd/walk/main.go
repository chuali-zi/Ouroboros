// Command walk runs bounded, synthetic regression cases against a disposable
// local product process. This is a consistency probe, not an agent evaluation.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/chuali-zi/Ouroboros/lab/internal/harness"
)

type histogram struct {
	// 10 us bins through 100 ms, then an overflow bin. The maximum is exact
	// to one microsecond. Storage stays flat even for long soak tests.
	Bin   [10001]uint64
	Count uint64
	Peak  int64
}

func (h *histogram) add(d time.Duration, _ int) {
	us := d.Microseconds()
	h.Bin[min(us/10, 10000)]++
	h.Count++
	h.Peak = max(h.Peak, us)
}
func (h *histogram) quant(p uint64) int64 {
	if h.Count == 0 {
		return 0
	}
	k := (p*h.Count + 99) / 100
	for i, n := range h.Bin {
		if n >= k {
			if i == 10000 {
				return -1
			}
			return int64(i+1) * 10
		}
		k -= n
	}
	return -1
}

type report struct {
	Phase       string    `json:"phase"`
	At          time.Time `json:"at"`
	Started     time.Time `json:"started"`
	Product     string    `json:"product"`
	SHA         string    `json:"sha256"`
	Pairs       int       `json:"pairs"`
	Steps       uint64    `json:"steps"`
	Loops       uint64    `json:"loops"`
	Replays     uint64    `json:"replays"`
	Expected404 uint64    `json:"expected_404"`
	Expired     uint64    `json:"expired"`
	Occupied    int       `json:"occupied"`
	Ring        int       `json:"ring"`
	Rotated     uint64    `json:"rotated"`
	RSS         int64     `json:"rss_kib"`
	PeakRSS     int64     `json:"max_sampled_rss_kib"`
	Median      int64     `json:"p50_lt_us"`
	P95         int64     `json:"p95_lt_us"`
	P99         int64     `json:"p99_lt_us"`
	Max         int64     `json:"max_us"`
	Error       string    `json:"error,omitempty"`
}

type trial struct {
	service                                        *harness.Product
	hist                                           histogram
	rep                                            report
	expectedLoops, expectedWrites, expectedMissing uint64
}

func (t *trial) pair(ctx context.Context, depth int) error {
	a, b := t.service.Client(), t.service.Client()
	a.Observe = t.hist.add
	b.Observe = t.hist.add
	list, e := a.Queue(ctx, 1)
	if e != nil {
		return e
	}
	control, e := b.Queue(ctx, 1)
	if e != nil {
		return e
	}
	if control.Queue.Items[0] != list.Queue.Items[0] || list.Revision != 1 {
		return errors.New("nonidentical initial view")
	}
	n := t.rep.Pairs
	if n%3 != 0 && list.Queue.Pages > 1 {
		page := 1 + (n*7)%list.Queue.Pages
		list, e = a.Queue(ctx, page)
		if e != nil {
			return e
		}
	}
	idx := (n*5 + 1) % len(list.Queue.Items)
	current := list.Queue.Items[idx].ID
	for j := 0; j < depth; j++ {
		src, e := a.Get(ctx, current)
		if e != nil {
			return e
		}
		if src.Ticket == nil || src.Ticket.State != "pending" || src.Revision != 1+j {
			return errors.New("unexpected ticket before review")
		}
		batch, e := a.Get(ctx, src.Ticket.Batch)
		if e != nil {
			return e
		}
		if batch.Batch == nil || batch.Batch.Asset != src.Ticket.Asset || batch.Batch.Stage != src.Ticket.Stage {
			return errors.New("batch disagreement")
		}
		found := false
		for _, x := range batch.Batch.Items {
			if x.ID == current && x.State == src.Ticket.State && x.Incoming == src.Ticket.Incoming {
				found = true
			}
		}
		if !found {
			return errors.New("missing inverse batch membership")
		}
		key := "case-" + strconv.Itoa(n) + "-step-" + strconv.Itoa(j)
		decision := []string{"accepted", "recheck"}[(n+j)%2]
		rec, e := a.Review(ctx, current, src.Revision, decision, key, 200)
		if e != nil {
			return e
		}
		if rec.Receipt == nil || rec.Revision != src.Revision+1 || rec.Receipt.Ticket != current || rec.Receipt.Decision != decision || rec.Receipt.Next != src.Ticket.Next {
			return errors.New("wrong receipt")
		}
		t.expectedWrites++
		replay, e := a.Review(ctx, current, src.Revision, decision, key, 200)
		if e != nil {
			return e
		}
		if replay.Receipt == nil || *replay.Receipt != *rec.Receipt {
			return errors.New("retry changed the receipt")
		}
		if j == 0 {
			virgin, e := b.Get(ctx, current)
			if e != nil {
				return e
			}
			if virgin.Ticket == nil || virgin.Ticket.State != "pending" || virgin.Ticket.Receipt != "" || virgin.Revision != 1 {
				return errors.New("cross-session update")
			}
			denied, e := b.Expect(ctx, rec.ID, 404)
			if e != nil {
				return e
			}
			if denied.Error != "unknown" {
				return errors.New("unexpected missing receipt status")
			}
			t.expectedMissing++
		}
		next := rec.Receipt.Next
		if next != "" {
			dst, e := a.Get(ctx, next)
			if e != nil {
				return e
			}
			if dst.Ticket == nil || dst.Ticket.Prior != current || dst.Ticket.Incoming != rec.ID || dst.Ticket.Handover == nil || *dst.Ticket.Handover != *rec.Receipt {
				return errors.New("broken handover")
			}
			t.expectedLoops++
		}
		back, e := a.Get(ctx, rec.ID)
		if e != nil {
			return e
		}
		if back.Receipt == nil || *back.Receipt != *rec.Receipt {
			return errors.New("inconsistent readback")
		}
		original, e := a.Get(ctx, current)
		if e != nil {
			return e
		}
		if original.Ticket == nil || original.Ticket.State != decision || original.Ticket.Receipt != rec.ID {
			return errors.New("missing side effect")
		}
		if next == "" {
			break
		}
		current = next
	}
	t.rep.Pairs++
	return nil
}
func (t *trial) verify(ctx context.Context, cap int) error {
	s, e := t.service.Snapshot(ctx)
	if e != nil {
		return e
	}
	m := s.Total
	r := &t.rep
	r.Steps = m.Steps
	r.Loops = m.Loops
	r.Replays = m.Replays
	r.Expected404 = t.expectedMissing
	r.Expired = m.Expired
	r.Occupied = len(s.Active)
	r.Ring = len(s.Events)
	r.Rotated = s.Overwritten
	r.RSS = t.service.RSSKiB()
	r.PeakRSS = max(r.PeakRSS, r.RSS)
	if m.Sessions != uint64(2*r.Pairs) || uint64(len(s.Active))+m.Expired != m.Sessions || m.Steps != t.hist.Count || m.Errors != t.expectedMissing || m.Loops != t.expectedLoops || m.Handoffs != t.expectedLoops || m.Reviews != t.expectedWrites || m.Replays != t.expectedWrites || m.Limited+m.Refused != 0 {
		return fmt.Errorf("accounting mismatch after pair %d: %+v", r.Pairs, m)
	}
	if len(s.Events) > cap || uint64(len(s.Events))+s.Overwritten != m.Steps+m.Expired {
		return errors.New("incorrect event window size")
	}
	for i, x := range s.Events {
		if x.Seq != uint64(i)+s.Overwritten+1 {
			return errors.New("noncontiguous events")
		}
	}
	return nil
}
func (t *trial) emit(enc *json.Encoder, phase string, err error) error {
	r := t.rep
	r.At = time.Now().UTC()
	r.Phase = phase
	r.Median = t.hist.quant(50)
	r.P95 = t.hist.quant(95)
	r.P99 = t.hist.quant(99)
	r.Max = t.hist.Peak
	if err != nil {
		r.Error = err.Error()
	}
	return enc.Encode(r)
}
func run(ctx context.Context) (err error) {
	path := flag.String("binary", "../bin/ouroboros", "trusted local product binary")
	rounds := flag.Int("pairs", 8, "number of session pairs in a short check, 1..48")
	depth := flag.Int("depth", 4, "maximum consecutive reviews per session, 1..7")
	interval := flag.Duration("interval", 3*time.Second, "soak interval between session pairs (at least 1s)")
	span := flag.Duration("duration", 0, "optional sustained test duration (up to 24h)")
	every := flag.Duration("report", time.Minute, "minimum time between progress reports")
	output := flag.String("out", "-", "new JSON Lines output file, or - for stdout")
	flag.Parse()
	if *rounds < 1 || *rounds > 48 || *depth < 1 || *depth > 7 || *span < 0 || *span > 24*time.Hour || *interval < time.Second || *every < time.Second {
		return errors.New("invalid test bounds")
	}
	writer := os.Stdout
	if *output != "-" {
		f, e := os.OpenFile(*output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return e
		}
		defer f.Close()
		writer = f
	}
	enc := json.NewEncoder(writer)
	f, e := os.Open(*path)
	if e != nil {
		return e
	}
	hash := sha256.New()
	_, e = io.Copy(hash, f)
	_ = f.Close()
	if e != nil {
		return e
	}
	opt := harness.Default(*path)
	prod, e := harness.Start(opt)
	if e != nil {
		return e
	}
	start := time.Now()
	t := &trial{service: prod, rep: report{Started: start.UTC(), Product: prod.Version, SHA: hex.EncodeToString(hash.Sum(nil))}}
	defer func() {
		err = errors.Join(err, prod.Close())
		phase := "finished"
		if err != nil {
			phase = "failed"
		}
		err = errors.Join(err, t.emit(enc, phase, err))
	}()
	if err = t.emit(enc, "started", nil); err != nil {
		return err
	}
	last := start
	for {
		if err = t.pair(ctx, *depth); err != nil {
			return err
		}
		if err = t.verify(ctx, opt.Events); err != nil {
			return err
		}
		if *span == 0 {
			if t.rep.Pairs >= *rounds {
				return nil
			}
			continue
		}
		if t.rep.Pairs == 1 || time.Since(last) >= *every {
			if err = t.emit(enc, "running", nil); err != nil {
				return err
			}
			last = time.Now()
		}
		remain := *span - time.Since(start)
		if remain <= 0 {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(min(*interval, remain)):
		}
		if time.Since(start) >= *span {
			break
		}
	}
	return t.verify(ctx, opt.Events)
}
func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
