package scene_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func TestGeneratedFilesAndInverseLinks(t *testing.T) {
	w := load(t)
	var l scene.Ledger
	count := 0
	for page := 1; page <= w.Pages(); page++ {
		v, e := w.Prepare(&l, scene.Request{Kind: scene.Queue, Page: page}, 0)
		if e != nil {
			t.Fatal(e)
		}
		for _, it := range v.View.Listing.Items {
			ticket := get(t, w, &l, scene.Ticket, it.ID).Detail
			var last *scene.Sheet
			id := ticket.Archive
			for h := 1; h <= w.Depth(); h++ {
				x := get(t, w, &l, scene.Document, id).Sheet
				y := get(t, w, &l, scene.Document, x.Peer).Sheet
				count += 2
				if x.Type != "transfer" || y.Type != "verification" || x.Peer != y.ID || y.Peer != x.ID {
					t.Fatal("reciprocal views", id)
				}
				a, b := *x, *y
				a.Type, a.ID, a.Peer = b.Type, b.ID, b.Peer
				if a != b || x.Hop != h || x.Ticket != it.ID || x.Batch != it.Batch || x.Before+x.Added != x.After || x.Added > 3 || x.Added < 1 {
					t.Fatal("fact mismatch", id)
				}
				if h == 1 && (x.Input != it.ID || x.Prior != "") {
					t.Fatal("initial", id)
				}
				if last != nil && (last.After != x.Before || last.Output != x.Input || x.Prior != last.ID || x.Sender != last.Receiver) {
					t.Fatal("forward discontinuity", id)
				}
				id = x.Next
				last = x
			}
			if id != "" {
				t.Fatal("limit", it)
			}
		}
	}
	if count != 9216 || l.Writes() != 0 {
		t.Fatal(count)
	}
}
func TestNewBranchRequiresOwnDecision(t *testing.T) {
	w := load(t)
	for i, decision := range []string{"accepted", "recheck"} {
		var local, other scene.Ledger
		id := get(t, w, &local, scene.Queue, "").Listing.Items[0].ID
		res, err := w.Prepare(&local, scene.Request{Kind: scene.Review, ID: id, Revision: 1, Decision: decision, Key: "publish-one"}, 1)
		if err != nil {
			t.Fatal(err)
		}
		r := res.View.Record
		ref := r.Archive
		request := scene.Request{Kind: scene.Document, ID: ref}
		if _, e := w.Prepare(&local, request, 1); !errors.Is(e, scene.ErrNotFound) {
			t.Fatal("unpublished")
		}
		local.Publish(res.Change)
		x := get(t, w, &local, scene.Document, ref).Sheet
		if x.Input != r.ID || x.Receipt != r.ID {
			t.Fatal("wrong root")
		}
		if _, e := w.Prepare(&other, request, 1); !errors.Is(e, scene.ErrNotFound) {
			t.Fatal("another session")
		}
		request.ID = fmt.Sprintf("D-0001%c01V", "FA"[i])
		if _, e := w.Prepare(&local, request, 1); !errors.Is(e, scene.ErrNotFound) {
			t.Fatal("opposite branch")
		}
	}
}
func BenchmarkGeneratedSheet(b *testing.B) {
	w := load(b)
	for _, station := range []int{1, 12, 23, 24} {
		b.Run(fmt.Sprintf("station-%02d", station), func(b *testing.B) {
			req := scene.Request{Kind: scene.Document, ID: fmt.Sprintf("D-0001I%02dT", station)}
			l := new(scene.Ledger)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, e := w.Prepare(l, req, 0); e != nil {
					b.Fatal(e)
				}
			}
		})
	}
}
