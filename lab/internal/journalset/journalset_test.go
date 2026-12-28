package journalset

import "testing"

func TestPartialFolder(t *testing.T) {
	for _, group := range []string{"service", "fit"} {
		a := "results/" + group + "-prefix/a.jsonl"
		b := "results/" + group + "-restart/b.jsonl"
		c := "results/" + group + "-restart/c.jsonl"
		for _, pair := range []struct {
			paths []string
			want  string
		}{
			{[]string{a}, group + "-prefix"},
			{[]string{b, c}, group + "-restart"},
			{[]string{"scratch/)[file]/tmp.jsonl"}, group + "-prefix"},
		} {
			if got, e := PartialFolder(group, pair.paths); e != nil || got != pair.want {
				t.Fatal(got, e)
			}
		}
		for _, paths := range [][]string{nil, {a, b}, {b, a}} {
			if _, e := PartialFolder(group, paths); e == nil {
				t.Fatal(paths)
			}
		}
	}
	if _, err := PartialFolder("../x", []string{"a"}); err == nil {
		t.Fatal("unknown group")
	}
}
