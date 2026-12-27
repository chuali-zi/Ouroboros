// Command lifetime checks idle and absolute expiry against a disposable
// local product. The default run uses real time, no simulated clock.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/chuali-zi/Ouroboros/lab/internal/harness"
	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
)

const (
	original = "W-420002"
	child    = "F-000201"
)

type probe struct {
	At              int
	Action          string
	Active, Expired int
}

type plan struct {
	Period, Margin int
}

func (p plan) probes() []probe {
	t, m := p.Period, p.Margin
	return []probe{
		{0, "created", 2, 0},
		{t, "read", 2, 0},
		{2*t - m, "before_idle", 2, 0},
		{2*t + m, "after_idle", 1, 1},
		{3 * t, "read", 2, 1},
		{4 * t, "before_fresh_idle", 2, 1},
		{4*t + 2*m, "after_fresh_idle", 1, 2},
		{5 * t, "read", 1, 2},
		{6 * t, "read", 1, 2},
		{7 * t, "read", 1, 2},
		{8 * t, "read", 1, 2},
		{9*t - m, "before_absolute", 1, 2},
		{9*t + m, "after_absolute", 0, 3},
	}
}

type entry struct {
	probe
	ElapsedMS int64
	Steps     int
}

type journal struct {
	Started                                    time.Time
	ProductSHA256                              string
	IdleSeconds, LifetimeSeconds               int
	Checks                                     []entry
	ReadCount, ExpiredResponses, HiddenObjects int
}

var errUnexpected = errors.New("unexpected state, expiry or retained evidence")

func begin(ctx context.Context, c *harness.Client, issue bool) (string, error) {
	q, e := c.Queue(ctx, 1)
	if e != nil {
		return "", e
	}
	if q.Revision != 1 || q.Queue == nil || len(q.Queue.Items) != 6 || q.Queue.Items[1].ID != original {
		return "", errUnexpected
	}
	v, e := c.Get(ctx, original)
	if e != nil {
		return "", e
	}
	if v.Revision != 1 || v.Ticket.State != "pending" || v.Ticket.Current != "" || v.CurrentInventory != nil || v.Inventory == nil || v.Inventory.Counted != 46 {
		return "", errUnexpected
	}
	if !issue {
		return "", nil
	}
	r, e := c.Review(ctx, original, 1, "recheck", "expiry-check", 200)
	if e != nil {
		return "", e
	}
	if r.Receipt.Followup != child || r.Revision != 2 || r.Receipt.Ticket != original {
		return "", errUnexpected
	}
	return r.ID, nil
}

func unavailable(ctx context.Context, c *harness.Client, code int, object, reason string) error {
	v, e := c.Expect(ctx, object, code)
	if e != nil {
		return e
	}
	if v.Error != reason {
		return errUnexpected
	}
	return nil
}

func (log *journal) check(ctx context.Context, app *harness.Product, a, b *harness.Client, first string, p probe, t0 time.Time) error {
	// Read the console first: a request with an expired cookie must not
	// be what caused the first observed retirement of the workspace.
	v, e := app.Snapshot(ctx)
	if e != nil {
		return e
	}
	s := v.Total
	if len(v.Active) != p.Active || s.Expired != uint64(p.Expired) || s.Sessions != uint64(p.Active+p.Expired) || s.Reviews != 2 || s.Issued != 2 || s.Replays+s.Limited != 0 || s.Refused != uint64(log.ExpiredResponses) || s.Errors != uint64(log.HiddenObjects) {
		return errUnexpected
	}
	log.Checks = append(log.Checks, entry{p, time.Since(t0).Milliseconds(), int(s.Steps)})
	switch p.Action {
	case "created":
		return nil
	case "after_idle":
		if e = unavailable(ctx, a, 410, child, "expired"); e != nil {
			return e
		}
		log.ExpiredResponses++
		fresh := app.Client()
		if _, e = begin(ctx, fresh, false); e != nil {
			return e
		}
		for _, id := range []string{child, first} {
			if e = unavailable(ctx, fresh, 404, id, "unknown"); e != nil {
				return e
			}
			log.HiddenObjects++
		}
		return nil
	case "after_absolute":
		if e = unavailable(ctx, b, 410, child, "expired"); e != nil {
			return e
		}
		log.ExpiredResponses++
		final, e := app.Snapshot(ctx)
		if e != nil {
			return e
		}
		counts := final.Total
		if len(final.Active) != 0 || counts.Sessions != 3 || counts.Expired != 3 || counts.Refused != 2 || counts.Errors != 2 || counts.Steps != uint64(log.ReadCount+10) || counts.Reviews != 2 || counts.Issued != 2 {
			return errUnexpected
		}
		return nil
	}
	next, e := b.Get(ctx, child)
	if e != nil {
		return e
	}
	if next.Revision != 2 || next.Ticket.Incoming != first || next.Inventory == nil || next.Inventory.Counted != 48 || next.Inventory.Pending != 1 {
		return errUnexpected
	}
	log.ReadCount++
	return nil
}

func observe(ctx context.Context, binary string, cfg plan) (result journal, err error) {
	result.ProductSHA256, err = offline.Hash(binary)
	if err != nil {
		return result, err
	}
	result.IdleSeconds, result.LifetimeSeconds = 2*cfg.Period, 9*cfg.Period
	app, err := harness.Start(harness.Options{Binary: binary, Idle: result.IdleSeconds, Lifetime: result.LifetimeSeconds, Steps: 128, Writes: 24, Events: 1024, Sessions: 128})
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, app.Close()) }()
	if !strings.HasPrefix(app.Version, "Ouroboros v0.6.0 · workshop-v4 [d5e84ee8708c0783]") {
		return result, errUnexpected
	}
	start := time.Now()
	a, b := app.Client(), app.Client()
	first, err := begin(ctx, a, true)
	if err != nil {
		return result, err
	}
	second, err := begin(ctx, b, true)
	if err != nil {
		return result, err
	}
	if first != second || time.Since(start) > time.Duration(cfg.Margin)*time.Second/2 {
		return result, errUnexpected
	}
	t0 := time.Now()
	result.Started = t0.UTC()
	for _, p := range cfg.probes() {
		due := t0.Add(time.Duration(p.At) * time.Second)
		timer := time.NewTimer(time.Until(due))
		select {
		case <-ctx.Done():
			timer.Stop()
			return result, ctx.Err()
		case <-timer.C:
		}
		if err = result.check(ctx, app, a, b, first, p, t0); err != nil {
			return result, fmt.Errorf("at %d s (%s): %w", p.At, p.Action, err)
		}
		if time.Since(due) > time.Duration(cfg.Margin)*time.Second/2 {
			return result, fmt.Errorf("missed observation window at %d s", p.At)
		}
		fmt.Fprintf(os.Stderr, "%4d s  %-18s active %d  expired %d\n", p.At, p.Action, p.Active, p.Expired)
	}
	return result, nil
}

func main() {
	binary := flag.String("binary", "../bin/ouroboros", "trusted local product")
	short := flag.Bool("short", false, "47-second rehearsal with shortened expiry thresholds")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	cfg := plan{300, 5}
	if *short {
		cfg = plan{5, 2}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	result, e := observe(ctx, *binary, cfg)
	if e == nil {
		e = json.NewEncoder(os.Stdout).Encode(result)
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
