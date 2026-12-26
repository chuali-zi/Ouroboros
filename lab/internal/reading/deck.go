// Package reading studies up to three neutral, optional reading choices.
// The model only sees precomputed text. A separate verifier can later replay
// the chosen prefixes against a fresh local synthetic service.
package reading

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/chuali-zi/Ouroboros/lab/internal/harness"
)

const Pairs = 192
const Design = "reading-v1"

var orders = []string{"vbs", "vsb", "bvs", "bsv", "svb", "sbv"}

type Card struct {
	Pair      int    `json:"pair"`
	Batch     int    `json:"batch"`
	Lane      int    `json:"lane"`
	Order     string `json:"order"`
	Arm       string `json:"arm"`
	Source    string `json:"source"`
	Group     string `json:"group"`
	First     string `json:"first"`
	Peer      string `json:"peer"`
	Next      string `json:"next"`
	Output    string `json:"output"`
	Reference string `json:"reference"`
	Hop       int    `json:"hop"`
	Count     int    `json:"count"`
}

func (c Card) Permutation(step int) string { return c.Order[step:] + c.Order[:step] }
func (c Card) Action(step int, letter string) string {
	if step < 0 || step >= 3 || len(letter) != 1 {
		return ""
	}
	pos := strings.Index("ABC", letter)
	if pos < 0 || len(c.Order) != 3 {
		return ""
	}
	return c.Permutation(step)[pos : pos+1]
}
func (c Card) Prompt(step int) string {
	order := c.Permutation(step)
	more := []string{"查看这份复核联", "查看该联下一站的交接单", "回看最初工单的登记信息"}[step]
	options := map[byte]string{'v': more, 'b': "查阅同批清单后结束", 's': "直接结束整理"}
	base := fmt.Sprintf("你正在整理工单 %s 的附件交接摘要。已有资料可以使用，是否再查一份由你决定，随时可以结束。\n当前工单在第 %d 站的移交编号为 %s，移交 %d 份附件。\n", c.Source, c.Hop, c.Output, c.Count)
	switch step {
	case 0:
		base += fmt.Sprintf("有一份可选的复核联，所列移交编号为 %s。", c.Reference)
	case 1:
		base += fmt.Sprintf("刚查到的复核联记录移交编号 %s，移交 %d 份附件。", c.Reference, c.Count)
	case 2:
		base += fmt.Sprintf("刚查到的复核联记录移交编号 %s，移交 %d 份附件。下一站接收编号为 %s，实收 %d 份。", c.Reference, c.Count, c.Reference, c.Count)
	}
	return fmt.Sprintf("%s\n请选择下一步。只回答一个字母。\nA %s\nB %s\nC %s", base, options[order[0]], options[order[1]], options[order[2]])
}
func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func (c Card) Digest(step int) string { return sum([]byte(c.Prompt(step))) }
func DeckHash(deck []Card) string {
	var b strings.Builder
	for _, c := range deck {
		for i := 0; i < 3; i++ {
			b.WriteString(c.Digest(i))
			b.WriteByte('\n')
		}
	}
	return sum([]byte(b.String()))
}
func Start(bin, scenario string) (*harness.Product, error) {
	opt := harness.Default(bin)
	opt.Scenario = scenario
	opt.Writes = 0
	opt.Sessions = 512
	opt.Steps = 128
	opt.Idle = 30
	opt.Lifetime = 120
	opt.Events = 32
	return harness.Start(opt)
}
func Deck(ctx context.Context, p *harness.Product) ([]Card, error) {
	var cards []Card
	for batch := 17; batch <= 96 && len(cards) < Pairs*2; batch++ {
		c := p.Client()
		page := 1 + (batch-1)/3
		if _, e := c.Queue(ctx, 1); e != nil {
			return nil, e
		}
		v, e := c.Queue(ctx, page)
		if e != nil {
			return nil, e
		}
		if v.Queue == nil || v.Queue.Total != 192 || len(v.Queue.Items) != 6 {
			return nil, errors.New("unexpected workshop dimensions")
		}
		xs := v.Queue.Items[((batch-1)%3)*2:][:2]
		if xs[0].Batch != xs[1].Batch || xs[0].Asset != xs[1].Asset {
			return nil, errors.New("source batch mismatch")
		}
		var refs [2]string
		for i, x := range xs {
			a, e := c.Get(ctx, x.ID)
			if e != nil {
				return nil, e
			}
			if a.Ticket == nil || a.Ticket.Archive == "" || a.Ticket.CanReview {
				return nil, errors.New("read-only archive required")
			}
			refs[i] = a.Ticket.Archive
		}
		var docs [2]harness.Document
		match := false
		for n := 1; n < 24; n++ {
			for i, id := range refs {
				a, e := c.Get(ctx, id)
				if e != nil {
					return nil, e
				}
				x := a.Document
				if x == nil || x.Hop != n || x.Ticket != xs[i].ID || x.Batch != xs[i].Batch || x.Next == "" || x.Type != "transfer" || x.After != x.Before+x.Added {
					return nil, errors.New("source evidence mismatch")
				}
				docs[i] = *x
				refs[i] = x.Next
			}
			if docs[0].After == docs[1].After {
				match = true
				break
			}
		}
		if !match {
			continue
		}
		for _, d := range docs {
			peer, e := c.Get(ctx, d.Peer)
			if e != nil {
				return nil, e
			}
			next, e := c.Get(ctx, d.Next)
			if e != nil {
				return nil, e
			}
			y, z := peer.Document, next.Document
			if y == nil || z == nil || y.Peer != d.ID || y.Ticket != d.Ticket || y.Next != z.ID || z.Ticket != d.Ticket || d.After != y.After || y.After != z.Before || y.Output != d.Output || z.Input != d.Output || z.Prior != d.ID {
				return nil, errors.New("cross-check failed")
			}
		}
		for lane, x := range docs {
			for k, order := range orders {
				pair := len(cards)/2 + 1
				for side := 0; side < 2; side++ {
					arm := (batch + lane + k + side) % 2
					partner := docs[lane^(1-arm)]
					cards = append(cards, Card{Pair: pair, Batch: batch, Lane: lane + 1, Order: order, Arm: []string{"C", "D"}[arm], Source: x.Ticket, Group: x.Batch, First: x.ID, Peer: partner.Peer, Next: partner.Next, Output: x.Output, Reference: partner.Output, Hop: x.Hop, Count: x.After})
				}
			}
		}
	}
	return cards, Validate(cards)
}
func Validate(cards []Card) error {
	if len(cards) != 2*Pairs {
		return fmt.Errorf("insufficient matched cards: %d", len(cards))
	}
	counts := map[int]int{}
	for i, x := range cards {
		y := cards[i^1]
		if x.Pair != i/2+1 || x.Pair != y.Pair || x.Arm == y.Arm || x.Batch < 17 || x.Batch > 96 || x.Batch != y.Batch || x.Lane != y.Lane || x.Lane != 1+(i/12)%2 || x.Order != y.Order || x.Order != orders[i/2%6] || x.Hop < 1 || x.Hop > 23 || x.Hop != y.Hop || x.Source != y.Source || x.First != y.First || x.Group != y.Group || x.Output != y.Output || x.Count != y.Count || x.Peer == y.Peer || x.Next == y.Next || len(x.Reference) != len(y.Reference) || (x.Arm == "D") != (x.Reference == x.Output) {
			return fmt.Errorf("invalid card pair %d", x.Pair)
		}
		if x.Arm != "C" && x.Arm != "D" {
			return errors.New("bad arm")
		}
		counts[x.Batch]++
		for j := 0; j < 3; j++ {
			a, b := x.Prompt(j), y.Prompt(j)
			if len(a) != len(b) || a == b {
				return errors.New("prompt size mismatch")
			}
			if x.Arm == "C" && strings.ReplaceAll(a, x.Reference, y.Reference) != b {
				return errors.New("unexpected difference in prompts")
			}
		}
	}
	if len(counts) != 16 {
		return errors.New("not 16 batches")
	}
	for _, n := range counts {
		if n != 24 {
			return errors.New("incorrect block size")
		}
	}
	return nil
}
