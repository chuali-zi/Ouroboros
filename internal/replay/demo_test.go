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
	if len(a.Frames) != 29 || len(a.Captions) != 29 || a.Frames[28].Total.Resolved != 1 || a.Frames[28].Total.Loops != 4 || a.Frames[19].Total.Loops != 2 || a.Frames[14].Total.Checks != 1 {
		t.Fatal("incomplete replay")
	}
	for i, f := range a.Frames {
		if len(f.Events) != i+1 || f.Total.Steps != uint64(i+1) {
			t.Fatal(i)
		}
	}
}
