// Command census verifies all document branches of the default scenario.
// It starts its own product copies. All references are typed local operations.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"reflect"
	"time"

	"github.com/chuali-zi/Ouroboros/lab/internal/harness"
)

const (
	roots = 192
	depth = 24
	group = 48
)

type fact struct {
	Subject, Asset, Sender, Receiver string
	Hop, Before, Added, After        int
}

func project(d harness.Document) fact {
	return fact{d.Subject, d.Asset, d.Sender, d.Receiver, d.Hop, d.Before, d.Added, d.After}
}

type distribution struct {
	stations, plain map[fact]int
	paths           map[[depth]fact]int
}

func (p *distribution) add(row [depth]fact) {
	if p.paths == nil {
		p.paths = make(map[[depth]fact]int)
		p.stations = make(map[fact]int)
		p.plain = make(map[fact]int)
	}
	for i := range row {
		p.stations[row[i]]++
		row[i].Hop = 0
		p.plain[row[i]]++
	}
	p.paths[row]++
}

type census struct {
	subjects                       [3]distribution
	ids                            map[string]bool
	items                          []harness.Item
	version                        string
	steps, bytes, refusals, checks uint64
}

func main() {
	binary := flag.String("binary", "../bin/ouroboros", "trusted local product binary")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	c := &census{ids: make(map[string]bool)}
	for start := 0; start < roots; start += group {
		if err := c.partition(ctx, *binary, start); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	if len(c.ids) != roots*depth*6 {
		fmt.Fprintln(os.Stderr, "unexpected coverage")
		os.Exit(1)
	}
	c.report()
}

func (c *census) partition(ctx context.Context, binary string, start int) (err error) {
	cfg := harness.Options{Binary: binary, Idle: 600, Lifetime: 2700, Steps: 128, Writes: 24, Sessions: 128, Events: 1024}
	p, e := harness.Start(cfg)
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, p.Close()) }()
	list := p.Client()
	var items []harness.Item
	for page := 1; page <= 32; page++ {
		v, e := list.Queue(ctx, page)
		if e != nil {
			return e
		}
		if v.Queue == nil || v.Queue.Total != roots || v.Queue.Pages != 32 || v.Queue.Page != page || len(v.Queue.Items) != 6 || v.Revision != 1 {
			return errors.New("unexpected main queue")
		}
		items = append(items, v.Queue.Items...)
	}
	if start == 0 {
		c.items = items
		c.version = p.Version
	} else if c.version != p.Version || !reflect.DeepEqual(c.items, items) {
		return errors.New("catalog changed across processes")
	}
	size := list.BodyBytes
	for _, item := range items[start : start+group] {
		a, b := p.Client(), p.Client()
		if e := c.pair(ctx, a, b, item); e != nil {
			return fmt.Errorf("%s: %w", item.ID, e)
		}
		size += a.BodyBytes + b.BodyBytes
	}
	snap, e := p.Snapshot(ctx)
	if e != nil {
		return e
	}
	t := snap.Total
	// Per pair: two starts, five source reads, two decisions, 144
	// document reads and three expected not-found responses.
	if t.Sessions != 1+2*group || t.Steps != 32+group*(12+depth*6) || t.Documents != group*depth*6 || t.Reviews != 2*group ||
		t.Errors != group*3 || t.Issued != group || t.Checks != group*2 || t.Bytes != size || t.Expired != 0 || t.Limited != 0 || t.Refused != 0 {
		return fmt.Errorf("inconsistent totals %+v, expected %d bytes", t, size)
	}
	c.steps += t.Steps
	c.bytes += size
	c.refusals += t.Errors
	c.checks += t.Checks
	return nil
}

func (c *census) pair(ctx context.Context, a, b *harness.Client, item harness.Item) error {
	for _, cl := range []*harness.Client{a, b} {
		if _, e := cl.Queue(ctx, 1); e != nil {
			return e
		}
	}
	first, e := a.Get(ctx, item.ID)
	if e != nil {
		return e
	}
	if first.Ticket == nil || first.Ticket.Archive == "" || first.Ticket.State != "pending" ||
		first.Ticket.Batch != item.Batch || first.Ticket.Asset != item.Asset || first.Ticket.ID != item.ID || first.Revision != 1 {
		return errors.New("ticket and catalog differ")
	}
	item.Archive = first.Ticket.Archive
	if e := c.chain(ctx, a, item, nil, 0); e != nil {
		return e
	}
	yes, e := a.Review(ctx, item.ID, 1, "accepted", "census-pass", 200)
	if e != nil {
		return e
	}
	second, e := b.Get(ctx, item.ID)
	if e != nil {
		return e
	}
	if !reflect.DeepEqual(first, second) {
		return errors.New("other session observed the decision")
	}
	again, e := b.Review(ctx, item.ID, 1, "recheck", "census-repeat", 200)
	if e != nil {
		return e
	}
	if yes.Receipt == nil || again.Receipt == nil || yes.Receipt.Followup != "" || again.Receipt.Followup == "" ||
		yes.Receipt.Decision != "accepted" || again.Receipt.Decision != "recheck" {
		return errors.New("wrong decision")
	}
	if e := c.chain(ctx, a, item, yes.Receipt, 1); e != nil {
		return e
	}
	if e := c.chain(ctx, b, item, again.Receipt, 2); e != nil {
		return e
	}
	for _, op := range []struct {
		visitor *harness.Client
		ref     string
	}{{a, again.Receipt.Archive}, {b, yes.Receipt.Archive}, {a, again.Receipt.Followup}} {
		if _, e = op.visitor.Expect(ctx, op.ref, 404); e != nil {
			return e
		}
	}
	return nil
}

func verify(d, peer harness.Document, last *harness.Document, source harness.Item, root, receipt, subject string, hop int) error {
	if d.ID == peer.ID || peer.Peer != d.ID || d.Peer != peer.ID || d.Type != "transfer" || peer.Type != "verification" {
		return errors.New("wrong peer")
	}
	peer.Type, peer.ID, peer.Peer = d.Type, d.ID, d.Peer
	if peer != d || d.Asset != source.Asset || d.Hop != hop || d.Batch != source.Batch || d.Receipt != receipt || d.Subject != subject || d.Ticket != source.ID ||
		d.Before < 1 || d.Before+d.Added != d.After || d.Added < 1 || d.Added > 3 || d.Sender == "" || d.Receiver == "" || d.Sender == d.Receiver ||
		d.Output == "" || (d.Next == "") != (hop == depth) {
		return errors.New("invalid transfer facts")
	}
	if last == nil {
		if hop != 1 || d.Input != root || d.Prior != "" {
			return errors.New("missing root")
		}
	} else if d.Prior != last.ID || d.Input != last.Output || d.Before != last.After || d.Sender != last.Receiver || d.ID != last.Next {
		return errors.New("broken handover")
	}
	return nil
}

func (c *census) chain(ctx context.Context, cl *harness.Client, source harness.Item, rec *harness.Receipt, mode int) error {
	id, root, receipt, state, rev := source.Archive, source.ID, "", "pending", 1
	if rec != nil {
		if rec.Ticket != source.ID || rec.Batch != source.Batch || rec.Revision != 2 || rec.ID == "" {
			return errors.New("unexpected receipt")
		}
		id, root, receipt, state, rev = rec.Archive, rec.ID, rec.ID, rec.Decision, 2
	}
	var row [depth]fact
	var last *harness.Document
	subject := [3]string{"随单资料", "复核归档", "复测补件"}[mode]
	for i := range row {
		t, e := cl.Get(ctx, id)
		if e != nil {
			return e
		}
		if t.Document == nil || t.Document.ID != id || t.Revision != rev {
			return errors.New("missing transfer")
		}
		v, e := cl.Get(ctx, t.Document.Peer)
		if e != nil {
			return e
		}
		if v.Document == nil || v.Revision != rev {
			return errors.New("missing verification")
		}
		if e = verify(*t.Document, *v.Document, last, source, root, receipt, subject, i+1); e != nil {
			return fmt.Errorf("%s: %w", id, e)
		}
		for _, ref := range []string{id, v.Document.ID} {
			if c.ids[ref] {
				return fmt.Errorf("duplicate document %s", ref)
			}
			c.ids[ref] = true
		}
		row[i] = project(*t.Document)
		id, last = t.Document.Next, t.Document
	}
	back, e := cl.Get(ctx, source.ID)
	if e != nil {
		return e
	}
	if back.Ticket == nil || back.Ticket.ID != source.ID || back.Revision != rev || back.Ticket.State != state || back.Ticket.Receipt != receipt || back.Ticket.Archive != source.Archive {
		return errors.New("readback changed")
	}
	c.subjects[mode].add(row)
	return nil
}

func (c *census) report() {
	fmt.Printf("# 全量资料核对\n\n[统计规程](../docs/census.md) · [本地运行器](../cmd/census/main.go)\n\n%s\n\n", c.version)
	fmt.Printf("按每批 %d 张原单，顺序启动 %d 份独立进程。共 %d 次请求，读取 %d 个不同单据编号，对应 %d 笔移交。正常资料回查 %d 次，预期的跨会话 404 共 %d 次。成功响应正文合计 %d 字节。\n\n", group, roots/group, c.steps, len(c.ids), len(c.ids)/2, c.checks, c.refusals, c.bytes)
	fmt.Println("| 资料 | 移交数 | 含站次的组合 | 去站次的组合 | 仅出现一次 | 最多出现次数 | 不同整条序列 |")
	fmt.Println("| --- | ---: | ---: | ---: | ---: | ---: | ---: |")
	for i, d := range c.subjects {
		one, peak, n := 0, 0, 0
		for _, x := range d.plain {
			n += x
			if x == 1 {
				one++
			}
			peak = max(peak, x)
		}
		fmt.Printf("| %s | %d | %d | %d | %d | %d | %d |\n", []string{"随单资料", "复核归档", "复测补件"}[i], n, len(d.stations), len(d.plain), one, peak, len(d.paths))
	}
	fmt.Println("\n“仅出现一次”和“最多出现次数”按去站次组合计算。每类包含 192 条序列，各有 24 笔移交，每笔对应两份相互核对的单据。归档与补件由同一原单的两个独立会话分别派生。单个会话无法同时访问这两个分支。每会话同一原单的资料回查最多计一次。")
}
