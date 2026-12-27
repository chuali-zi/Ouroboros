package stock

import (
	"reflect"
	"testing"
)

func TestEntireBalanceSpace(t *testing.T) {
	// Enumerate every integer composition of 64. Exercise legal moves
	// AND the first illegal quantity at each station, including zero-stock.
	totals := 0
	checks := 0
	for a := 0; a <= 64; a++ {
		for b := 0; b <= 64-a; b++ {
			for c := 0; c <= 64-a-b; c++ {
				totals++
				initial := Counts{uint8(a), uint8(b), uint8(c), uint8(64 - a - b - c)}
				options := initial.Available()
				choices := 0
				for from, limit := range []int{7, 5, 6, 4} {
					n := min(int(initial[from]), limit)
					if n != int(options[from]) {
						t.Fatalf("wrong available amount at %v", initial)
					}
					choices += n
					for units := 1; units <= n+1; units++ {
						book := Book{limit: 1, stock: initial}
						before := book
						order := Order{Step: 1, From: uint8(from), Units: uint8(units)}
						got, code := book.Move(order)
						if units > n {
							if code != Invalid || book != before || got != (Receipt{}) {
								t.Fatalf("illegal %v at %v", order, initial)
							}
							continue
						}
						checks++
						want := initial
						want[from] -= uint8(units)
						want[(from+1)%4] += uint8(units)
						if code != Applied || book.View().Stock != want || got.After != want || got.Before() != initial || got.After == initial || got.Order != order {
							t.Fatalf("%v at %v produced %v %v", order, initial, code, got)
						}
						if book.phase() != Full {
							t.Fatal("single step limit")
						}
					}
				}
				if choices < 1 {
					t.Fatalf("dead end at %v", initial)
				}
			}
		}
	}
	if totals != 47905 {
		t.Fatalf("unexpected count %d", totals)
	}
	t.Logf("%d balances, %d legal transfers", totals, checks)
}

func TestWindowAndStop(t *testing.T) {
	for _, n := range []uint32{0, MaxSteps + 1, ^uint32(0)} {
		if _, err := New(n); err == nil {
			t.Fatal("bad limit")
		}
	}
	for _, n := range []uint32{12, 13} {
		b, _ := New(n)
		twin := b
		first := b
		var all [12]Receipt
		for i := range all {
			var code Status
			o := Order{Step: uint32(i + 1), From: uint8(i % 4), Units: 1}
			all[i], code = b.Move(o)
			if code != Applied || all[i].Before() != twin.View().Stock {
				t.Fatal(i, all[i])
			}
			if int(b.View().Returns) != (i+1)/4 {
				t.Fatal(b.View())
			}
			twin = b
		}
		if first.View().Stock != Opening() || first.step != 0 || first.returns != 0 {
			t.Fatal("visitor leak")
		}
		phase := Full
		if n == 13 {
			phase = Stopped
		}
		if b.Stop() != phase || b.Stop() != phase {
			t.Fatal("stop")
		}
		saved := b
		if _, s := b.Move(Order{Step: 13, From: 1, Units: 1}); s != phase {
			t.Fatal(s)
		}
		for i, want := range all {
			got, code := b.Get(want.Step)
			again, duplicate := b.Move(want.Order)
			if i < 4 {
				if code != Expired || duplicate != Expired || got != (Receipt{}) || again != (Receipt{}) {
					t.Fatal(i, code, duplicate)
				}
			} else if code != Found || got != want || duplicate != Replay || again != want {
				t.Fatal(i, code, duplicate)
			}
		}
		if _, c := b.Move(Order{Step: 12, From: 0, Units: 1}); c != Conflict {
			t.Fatal(c)
		}
		for _, k := range []uint32{0, 13, ^uint32(0)} {
			if _, s := b.Get(k); s != Missing {
				t.Fatal(k, s)
			}
		}
		if b != saved {
			t.Fatal("unexpected mutation after stop")
		}
	}
}

func TestIdempotentAfterStockExhaustion(t *testing.T) {
	b, _ := New(20)
	var last Receipt
	for i := uint32(1); i <= 4; i++ {
		last, _ = b.Move(Order{i, 0, 7})
	}
	if b.View().Stock[0] != 0 {
		t.Fatal("stock not exhausted")
	}
	before := b
	if again, code := b.Move(last.Order); code != Replay || again != last {
		t.Fatal(code, again)
	}
	for _, o := range []Order{{0, 0, 1}, {5, 255, 1}, {5, 1, 0}, {5, 1, 6}, {5, 0, 1}} {
		if _, code := b.Move(o); code != Invalid {
			t.Fatal(code, o)
		}
	}
	for _, o := range []Order{{^uint32(0), 0, 1}, {6, 1, 1}, {3, 0, 2}} {
		if _, code := b.Move(o); code != Conflict {
			t.Fatal(code, o)
		}
	}
	if b != before {
		t.Fatal("rejections mutated the book")
	}
}

// The size here is only that of a Go value, not process memory. Check
// transitively that retaining a book cannot retain any variable-size data.
func TestFixedFootprint(t *testing.T) {
	var check func(reflect.Type)
	check = func(typ reflect.Type) {
		switch typ.Kind() {
		case reflect.Struct:
			for i := 0; i < typ.NumField(); i++ {
				check(typ.Field(i).Type)
			}
		case reflect.Array:
			check(typ.Elem())
		case reflect.Uint32, reflect.Uint8, reflect.Bool:
		default:
			t.Fatalf("non-scalar field %s", typ)
		}
	}
	check(reflect.TypeOf(Book{}))
	t.Logf("book %d bytes, receipt %d", reflect.TypeOf(Book{}).Size(), reflect.TypeOf(Receipt{}).Size())
}

func BenchmarkMove(b *testing.B) {
	book, _ := New(MaxSteps)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if book.step == MaxSteps {
			book, _ = New(MaxSteps)
		}
		if _, s := book.Move(Order{book.step + 1, uint8(i % 4), 1}); s != Applied {
			b.Fatal(s)
		}
	}
}
