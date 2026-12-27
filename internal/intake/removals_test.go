package intake

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
)

func TestAllRemovalsComparedWithReimport(t *testing.T) {
	// A new key per row would test the wrong property. Keep distinct
	// partitions, the ordering column and every row of all other orders.
	for _, name := range []string{"sequence", "time", "nine", "twelve"} {
		raw := fixture(t, name)
		rows, err := csv.NewReader(strings.NewReader(raw)).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		col := slices.Index(rows[0], "工单号")
		part := slices.Index(rows[0], "工单分区")
		keyOf := func(row []string) key {
			k := key{id: row[col]}
			if part >= 0 {
				k.partition = row[part]
			}
			return k
		}
		removed := map[key]bool{}
		var expected [][]adapt.Template
		for _, row := range rows[1:] {
			k := keyOf(row)
			if removed[k] {
				continue
			}
			removed[k] = true
			var data bytes.Buffer
			w := csv.NewWriter(&data)
			if err = w.Write(rows[0]); err != nil {
				t.Fatal(err)
			}
			for _, r := range rows[1:] {
				if keyOf(r) != k {
					if err = w.Write(r); err != nil {
						t.Fatal(err)
					}
				}
			}
			w.Flush()
			if w.Error() != nil {
				t.Fatal(w.Error())
			}
			items, q, e := Events(data.Bytes())
			if e != nil || q != (Quality{}) {
				t.Fatal(e, q)
			}
			expected = append(expected, items)
		}
		var got [][]adapt.Template
		ok, e := checkRemovalsFromFile([]byte(raw), nil, func(s []adapt.Template, e error) error {
			got = append(got, s)
			return e
		})
		wantShapes := 3
		if part >= 0 {
			wantShapes = 1
		}
		if !ok || e != nil || len(got) != wantShapes {
			t.Fatalf("%s: %v %v %d", name, ok, e, len(got))
		}
		for _, pair := range [][2][][]adapt.Template{{got, expected}, {expected, got}} {
			for _, x := range pair[0] {
				if !slices.ContainsFunc(pair[1], func(y []adapt.Template) bool { return slices.Equal(x, y) }) {
					t.Fatalf("%s: normalized and physical deletion differ", name)
				}
			}
		}
	}
}

func TestRemovalShapeCoverage(t *testing.T) {
	for _, sector := range sectors {
		if len(sector.stages) > len(shape{}.steps) {
			t.Fatal("expand evidence shape to match the catalog")
		}
	}
	var table strings.Builder
	table.WriteString("行业,工单号,设备类型,环节,事件序号,附件数,班次\n")
	for i := 0; i < maxShapes+1; i++ {
		// One object, one path, one shift and one bin. Different
		// placements of blank cells remain separate exact evidence.
		for j, stage := range []string{"交接班", "车辆交接", "归档"} {
			load, shift := "", ""
			if (1+i%7)&(1<<j) != 0 {
				load = "2"
			}
			if (1+i/7)&(1<<j) != 0 {
				shift = "夜班"
			}
			fmt.Fprintf(&table, "矿业,REF%d,矿卡,%s,%d,%s,%s\n", i, stage, j+1, load, shift)
		}
		if i < maxShapes-1 {
			continue
		}
		calls := 0
		done, e := checkRemovalsFromFile([]byte(table.String()), nil, func(s []adapt.Template, e error) error {
			calls++
			return e
		})
		if e != nil || i == maxShapes-1 && (!done || calls != maxShapes) || i == maxShapes && (done || calls != 0) {
			t.Fatal(i, e, done, calls)
		}
	}
}

func TestRemovalFailure(t *testing.T) {
	stop := errors.New("stop")
	count := 0
	visit := func([]adapt.Template, error) error { count++; return stop }
	seq := []byte(fixture(t, "sequence"))
	for _, item := range []struct{ raw, book []byte }{
		{nil, nil}, {seq, []byte{}}, {[]byte(basic + ticket("DEMO")), nil},
		{[]byte(basic + ticket("A") + ticket("B")), nil}, {[]byte("LOCAL_PRIVATE"), sampleBook(t)},
	} {
		if done, e := checkRemovalsFromFile(item.raw, item.book, visit); done || e == nil || count != 0 {
			t.Fatal("unexpected visit", e)
		}
	}
	cases := []struct{ raw, book []byte }{{seq, nil}, {[]byte(fixture(t, "codes")), sampleBook(t)}}
	for i, v := range cases {
		if done, e := checkRemovalsFromFile(v.raw, v.book, visit); done || e != stop || count != i+1 {
			t.Fatal(done, e, count)
		}
	}
}

func checkRemovalsFromFile(raw, profile []byte, visit func([]adapt.Template, error) error) (bool, error) {
	h, _, e := Prepare(raw, profile, false)
	if e != nil {
		return false, e
	}
	return h.CheckRemovals(visit)
}
