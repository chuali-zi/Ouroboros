// Command capacity exercises the configured boundaries once in each of
// three fresh processes or 12 times in the same process. All limits are fixed.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/chuali-zi/Ouroboros/lab/internal/harness"
)

const (
	slots   = 128
	workers = 8
	idle    = 15
	writes  = 24
	steps   = 128
)

type actor struct {
	c             *harness.Client
	decision      string
	ids, receipts [writes]string
}

func (a *actor) enter(ctx context.Context) error {
	for i := 0; i < 4; i++ {
		q, e := a.c.Queue(ctx, i+1)
		if e != nil {
			return e
		}
		if q.Queue == nil || q.Queue.Page != i+1 || len(q.Queue.Items) != 6 || q.Revision != 1 {
			return errors.New("invalid page")
		}
		for j, x := range q.Queue.Items {
			if x.State != "pending" {
				return errors.New("shared state on entry")
			}
			a.ids[i*6+j] = x.ID
		}
	}
	return nil
}

func (a *actor) submit(ctx context.Context) error {
	for k, id := range a.ids {
		r, e := a.c.Review(ctx, id, k+1, a.decision, fmt.Sprintf("case-%04d", k), 200)
		if e != nil {
			return e
		}
		if r.Receipt == nil || r.Receipt.Ticket != id || r.Receipt.Decision != a.decision || r.Revision != k+2 {
			return errors.New("wrong receipt")
		}
		a.receipts[k] = r.Receipt.ID
	}
	v, e := a.c.Review(ctx, a.ids[0], 1, a.decision, "case-0000", 200)
	if e != nil {
		return e
	}
	if v.Revision != 2 || v.Receipt == nil || v.Receipt.ID != a.receipts[0] {
		return errors.New("retry lost original revision")
	}
	return nil
}

func (a *actor) finish(ctx context.Context) error {
	for i, id := range a.ids {
		r, e := a.c.Get(ctx, a.receipts[i])
		if e != nil {
			return e
		}
		if r.Receipt == nil || r.Receipt.Decision != a.decision || r.Revision != i+2 {
			return errors.New("historical record changed")
		}
		t, e := a.c.Get(ctx, id)
		if e != nil {
			return e
		}
		if t.Ticket == nil || t.Ticket.State != a.decision || t.Ticket.CanReview || t.Revision != writes+1 {
			return errors.New("workspace isolation failed")
		}
		d, e := a.c.Get(ctx, t.Ticket.Archive)
		if e != nil {
			return e
		}
		if d.Document == nil || d.Document.Ticket != id {
			return errors.New("document unavailable")
		}
		v, e := a.c.Get(ctx, d.Document.Peer)
		if e != nil {
			return e
		}
		if v.Document == nil || v.Document.Peer != d.ID || v.Document.After != d.Document.After {
			return errors.New("incorrect paired record")
		}
	}
	for _, id := range []string{a.ids[2], a.receipts[0], a.ids[0]} {
		if _, e := a.c.Get(ctx, id); e != nil {
			return e
		}
	}
	// Step 128 succeeded. The next request must be rejected without a new session.
	_, e := a.c.Expect(ctx, a.ids[0], 429)
	return e
}

func parallel(ctx context.Context, visitors []actor, f func(*actor, context.Context) error) error {
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for j := 0; j < min(workers, len(visitors)); j++ {
		wg.Add(1)
		go func(start int) {
			defer wg.Done()
			for i := start; i < len(visitors); i += workers {
				if err := f(&visitors[i], ctx); err != nil {
					errs <- err
					return
				}
			}
		}(j)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		return e
	}
	return nil
}

type sample struct {
	name                 string
	rss                  int64
	work, bytes, expired uint64
	active               int
}

// For each cycle, check only the increments since the preceding sweep.
// The events and active memberships are always those of the actual process.
type cycle struct {
	*harness.Product
	base harness.Totals
}

func (c cycle) snapshot(ctx context.Context) (harness.Snapshot, error) {
	s, e := c.Product.Snapshot(ctx)
	if e != nil {
		return s, e
	}
	t, b := s.Total, c.base
	s.Total = harness.Totals{
		Sessions: t.Sessions - b.Sessions, Steps: t.Steps - b.Steps, Errors: t.Errors - b.Errors,
		Expired: t.Expired - b.Expired, Refused: t.Refused - b.Refused, Reviews: t.Reviews - b.Reviews,
		Replays: t.Replays - b.Replays, Limited: t.Limited - b.Limited, Issued: t.Issued - b.Issued,
		Halted: t.Halted - b.Halted, Bytes: t.Bytes - b.Bytes,
	}
	return s, nil
}

func capture(ctx context.Context, p cycle, label string, visitors []actor, wantSteps, wantWrites, wantRefusals int) (sample, error) {
	s, e := p.snapshot(ctx)
	if e != nil {
		return sample{}, e
	}
	total := s.Total
	var bytes uint64
	for i := range visitors {
		bytes += visitors[i].c.BodyBytes
	}
	n := len(visitors)
	if len(s.Active) != n || total.Expired != 0 || total.Sessions != uint64(n) || total.Errors != 0 ||
		total.Reviews != uint64(n*wantWrites) || total.Steps != uint64(n*wantSteps) || total.Refused != uint64(wantRefusals) || total.Bytes != bytes {
		return sample{}, fmt.Errorf("accounting mismatch at %s: %+v", label, total)
	}
	for _, v := range s.Active {
		if v.Steps != wantSteps || v.Reviews != wantWrites {
			return sample{}, errors.New("unexpected per-visitor counts")
		}
	}
	if wantSteps == steps && (total.Replays != slots || total.Limited != slots || total.Issued != slots/2*(writes-1) || total.Halted != slots/2) {
		return sample{}, errors.New("boundary mismatch")
	}
	return sample{label, p.RSSKiB(), total.Steps, total.Bytes, total.Expired, n}, nil
}

func process(ctx context.Context, binary string, rounds int) (version string, runs [][]sample, err error) {
	p, e := harness.Start(harness.Options{Binary: binary, Idle: idle, Lifetime: 90, Steps: steps, Writes: writes, Sessions: slots, Events: 1024})
	if e != nil {
		return "", nil, e
	}
	defer func() { err = errors.Join(err, p.Close()) }()
	for i := 0; i < rounds; i++ {
		old, e := p.Snapshot(ctx)
		if e != nil {
			return "", nil, e
		}
		if len(old.Active) != 0 || old.Total.Expired != uint64(i*slots) || old.Total.Refused != uint64(i*(slots+2)) {
			return "", nil, errors.New("residual workspaces or refusals")
		}
		samples, e := once(ctx, cycle{p, old.Total}, i == rounds-1)
		if e != nil {
			return "", nil, fmt.Errorf("cycle %d: %w", i+1, e)
		}
		runs = append(runs, samples)
	}
	return p.Version, runs, nil
}

func once(ctx context.Context, p cycle, final bool) (samples []sample, err error) {
	var e error
	actors := make([]actor, slots)
	for i := range actors {
		actors[i].c = p.Client()
		actors[i].decision = []string{"accepted", "recheck"}[i%2]
	}
	previous := 0
	for _, n := range []int{1, 16, 64, 128} {
		if e = parallel(ctx, actors[previous:n], (*actor).enter); e != nil {
			return nil, e
		}
		x, problem := capture(ctx, p, "初始", actors[:n], 4, 0, 0)
		if problem != nil {
			return nil, problem
		}
		samples = append(samples, x)
		previous = n
	}
	if e = p.Client().StartExpect(ctx, 503); e != nil {
		return nil, e
	}
	if e = parallel(ctx, actors, (*actor).submit); e != nil {
		return nil, e
	}
	r, e := capture(ctx, p, "写满", actors, 29, writes, 1)
	if e != nil {
		return nil, e
	}
	samples = append(samples, r)
	if e = parallel(ctx, actors, (*actor).finish); e != nil {
		return nil, e
	}
	r, e = capture(ctx, p, "走满", actors, steps, writes, slots+1)
	if e != nil {
		return nil, e
	}
	samples = append(samples, r)
	// Give all sessions a full idle timeout and sweep via snapshot.
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(idle*time.Second + 100*time.Millisecond):
	}
	s, e := p.snapshot(ctx)
	if e != nil {
		return nil, e
	}
	if len(s.Active) != 0 || s.Total.Expired != slots || s.Total.Steps != slots*steps || s.Total.Limited != slots {
		return nil, errors.New("reclamation failed")
	}
	samples = append(samples, sample{"回收", p.RSSKiB(), s.Total.Steps, s.Total.Bytes, s.Total.Expired, len(s.Active)})
	if e = actors[0].c.StartExpect(ctx, 410); e != nil {
		return nil, e
	}
	if !final {
		return samples, nil
	}
	if _, e = p.Client().Queue(ctx, 1); e != nil {
		return nil, e
	}
	s, e = p.snapshot(ctx)
	if e != nil {
		return nil, e
	}
	if len(s.Active) != 1 || s.Total.Expired != slots || s.Total.Sessions != slots+1 || s.Total.Refused != slots+2 || s.Total.Steps != slots*steps+1 {
		return nil, errors.New("admission did not recover")
	}
	return samples, nil
}

func main() {
	binary := flag.String("binary", "../bin/ouroboros", "trusted local product binary")
	reuse := flag.Bool("reuse", false, "repeat 12 occupancy cycles in the same disposable product process")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	if *reuse {
		version, runs, e := process(ctx, *binary, 12)
		if e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		fmt.Printf("# 同一进程重复占用与回收\n\n%s\n\n", version)
		fmt.Println("| 轮次 | 接纳 128 个会话 | 写满 | 走满 | 到期释放 | 本轮过期 | 剩余占用 |")
		fmt.Println("| ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
		for i, r := range runs {
			fmt.Printf("| %d | %d | %d | %d | %d | %d | %d |\n", i+1, r[3].rss, r[4].rss, r[5].rss, r[6].rss, r[6].expired, r[6].active)
		}
		fmt.Println("\n四个阶段的内存单位为 KiB，负值表示当前平台不支持采样。各轮均保留同一进程和累计计数。每轮 16,384 个已记账步骤，逐次核对槽位、字节、重放、版本、预期拒绝和回收。详见[方法](../README.md)。")
		return
	}
	fmt.Println("# 容量、隔离与释放")
	for i := 1; i <= 3; i++ {
		version, runs, e := process(ctx, *binary, 1)
		if e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		fmt.Printf("\n## 第 %d 轮\n\n%s\n\n", i, version)
		fmt.Println("| 阶段 | 占用槽位 | 已记账步骤 | 成功正文字节 | 已过期 | 采样 RSS（KiB） |")
		fmt.Println("| --- | ---: | ---: | ---: | ---: | ---: |")
		for _, x := range runs[0] {
			fmt.Printf("| %s | %d | %d | %d | %d | %d |\n", x.name, x.active, x.work, x.bytes, x.expired, x.rss)
		}
	}
	fmt.Println("\n[运行方法与口径](../README.md) · [程序](../cmd/capacity/main.go)。表中各行是同一轮的累计值。每轮最后还验证一次旧会话得到 410 和新会话重新获准。RSS 为负表示平台不支持采样。")
}
