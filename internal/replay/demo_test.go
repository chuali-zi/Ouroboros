package replay

import (
	"reflect"
	"testing"
)

func TestBuiltFromHTTP(t *testing.T) {
	a, e := Build()
	if e != nil {
		t.Fatal(e)
	}
	b, e := Build()
	if e != nil || !reflect.DeepEqual(a, b) {
		t.Fatal("unstable replay", e)
	}
	if len(a.Frames) != 16 || len(a.Captions) != 16 || a.Frames[15].Total.Loops != 2 {
		t.Fatal("incomplete replay")
	}
	for i, f := range a.Frames {
		if len(f.Events) != i+1 || f.Total.Steps != uint64(i+1) {
			t.Fatal(i)
		}
	}
}
