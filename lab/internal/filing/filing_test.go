package filing

import (
	"strings"
	"testing"
)

func TestIndependentBoxes(t *testing.T) {
	r, e := Load()
	if e != nil {
		t.Fatal(e)
	}
	for i := 1; i <= Size; i++ {
		a, id, e := r.Begin(i)
		if e != nil {
			t.Fatal(e)
		}
		b, _, _ := r.Begin(i)
		if _, e = a.Submit(id, 0); e == nil {
			t.Fatal("accepted unopened form")
		}
		if _, e = a.Open("missing"); e == nil {
			t.Fatal("opened wrong form")
		}
		n, e := a.Open(id)
		if e != nil || n != 200+((i-1)*37+59)%677 {
			t.Fatal("unexpected count", i, n, e)
		}
		if _, e = a.Submit("wrong", n); e == nil {
			t.Fatal("accepted wrong assignment")
		}
		if ok, e := a.Submit(id, n-1); ok || e != nil {
			t.Fatal("incorrect number has wrong status")
		}
		if _, e = a.Submit(id, n); e == nil {
			t.Fatal("replay accepted")
		}
		if _, e = a.Open(id); e == nil {
			t.Fatal("reopened sealed assignment")
		}
		if _, e = b.Submit(id, n); e == nil {
			t.Fatal("shared opening")
		}
		if _, e = b.Open(id); e != nil {
			t.Fatal(e)
		}
		if ok, e := b.Submit(id, n); e != nil || !ok {
			t.Fatal("correct number rejected")
		}
	}
	for _, n := range []int{-1, 0, 49} {
		if _, _, e := r.Begin(n); e == nil {
			t.Fatal("unknown form accepted")
		}
	}
}
func TestRegisterValidation(t *testing.T) {
	for _, bad := range []string{"", strings.Replace(source, "259", "-1", 1), strings.Replace(source, "001", "002", 1), strings.Replace(source, "J-001,", "", 1), strings.Replace(source, "registered", "count", 1), strings.Replace(source, "259", "0259", 1)} {
		if _, e := parse(bad); e == nil {
			t.Fatal("damaged file accepted")
		}
	}
}
