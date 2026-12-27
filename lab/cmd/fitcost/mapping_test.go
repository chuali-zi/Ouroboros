package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestMappingCost(t *testing.T) {
	const path = "../../results/mapping-cost.txt"
	var dst bytes.Buffer
	if e := run([]string{"-mapping", path}, &dst); e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(dst.Bytes(), read(t, "../../results/mapping-cost.md")) {
		t.Fatal("mapping report drift")
	}
	for _, v := range []string{"2.599344", "3.072796", "47.080933", "55.664808", "56.377673", "4d6d8775da63ff4672390c05e5dcab6dacf9efa1102a0a2a77c5c3d3dc02557e"} {
		if !strings.Contains(dst.String(), v) {
			t.Fatal("missing", v)
		}
	}
	base := string(read(t, path))
	for _, change := range [][2]string{
		{"PASS", ""}, {"linux", "other"}, {"flows/op", "input/op"}, {"data-B/op", "b/op"},
		{"book-B/op", "data-B/op"}, {"full_256", "full_direct"}, {"542.0", "543.0"},
		{"3072796", "0"}, {"102451", "102452"}, {"5866 book-B/op", "0 book-B/op"},
	} {
		dst.Reset()
		bad := strings.Replace(base, change[0], change[1], 1)
		if bad == base || mappingReport(&dst, []byte(bad)) == nil || dst.Len() != 0 {
			t.Fatal("accepted altered readings", change)
		}
	}
}
