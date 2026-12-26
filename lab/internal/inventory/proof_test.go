package inventory

import (
	"testing"

	"github.com/chuali-zi/Ouroboros/lab/internal/harness"
)

func TestIndependentProjection(t *testing.T) {
	d := harness.Document{ID: "ref", Ticket: "root", Hop: 5, Type: "transfer", Subject: "随单资料", Before: 5, Added: 2, After: 7}
	v := harness.View{Inventory: &harness.Inventory{Source: d.Ticket, Reference: d.ID, Hop: 5, Listed: 7, Counted: 4, Pending: 3}}
	check := func(n, last int, valid bool) {
		t.Helper()
		e := verifyFact(v, &d, "root", n, last)
		if (e == nil) != valid {
			t.Fatal(n, last, e)
		}
	}
	check(0, 0, true)
	v.Inventory.Counted++
	check(0, 0, false)
	v.Inventory.Round, v.Inventory.Gained, v.Inventory.Pending = 1, 1, 2
	check(1, 4, false)
	v.Inventory.Counted, v.Inventory.Gained, v.Inventory.Pending = 6, 2, 1
	check(1, 4, true)
	d.After--
	check(1, 4, false)
	d.After++
	v.Inventory.Source = "unknown"
	check(1, 4, false)
}
