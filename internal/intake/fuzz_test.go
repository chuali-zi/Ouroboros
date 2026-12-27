package intake

import (
	"bytes"
	"encoding/csv"
	"slices"
	"strconv"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/adapt"
)

// FuzzEvents exercises business invariants, using only local synthetic rows.
// When both representations are well formed, opaque label changes, row order
// and a fresh set of temporary IDs must not change the generated templates.
func FuzzEvents(f *testing.F) {
	profile := sampleBook(f)
	codes := []byte(fixtureForFuzz(f))
	for _, s := range [][]byte{nil, {0, 1, 2}, {9, 0, 17, 8, 1, 2}, []byte("two routes"), {255, 255, 2, 20, 37, 1, 1}} {
		f.Add(uint8(0), s)
	}
	f.Add(uint8(1), []byte(basic+ticket("001")+ticket("1")+ticket("2")))
	f.Add(uint8(1), []byte(basic+ticket("NaN")))
	f.Add(uint8(2), codes)
	f.Add(uint8(2), bytes.Replace(codes, []byte("B32"), []byte("NA"), 1))
	f.Add(uint8(3), profile)
	f.Add(uint8(3), []byte(globalBook))
	f.Fuzz(func(t *testing.T, how uint8, raw []byte) {
		mode := how % 4
		if mode == 0 {
			// Generate 3–18 orders; every second order reuses a number
			// from a different partition. All histories contain three rows.
			syntheticEvents(t, raw, profile)
			return
		}
		if len(raw) > 8<<10 {
			return
		}
		eval := func() ([]adapt.Template, Quality, error) {
			switch mode {
			case 1:
				return Events(raw)
			case 2:
				return MappedEvents(raw, profile)
			default:
				return MappedEvents(codes, raw)
			}
		}
		got, q, err := eval()
		if err != nil {
			if got != nil || q != (Quality{}) {
				t.Fatal("partial result after refusal")
			}
			return
		}
		next, again, err := eval()
		if err != nil || q != again || len(got) < 1 || len(got) > adapt.MaxFlows || !slices.Equal(got, next) {
			t.Fatal("nondeterministic one-batch projection")
		}
	})
}

func fixtureForFuzz(f *testing.F) string {
	f.Helper()
	var b bytes.Buffer
	b.WriteString("业别码,编码域,单据流水,资产组,动作码,业务顺位,清点件数,排班码\n")
	for i := 0; i < 3; i++ {
		for j, role := range []string{"A10", "B32", "Z90"} {
			b.WriteString("K1,甲,F" + strconv.Itoa(i) + ",H7," + role + "," + strconv.Itoa(10+j) + ",3,D\n")
		}
	}
	return b.String()
}

func syntheticEvents(t testing.TB, seed, book []byte) {
	t.Helper()
	var plain, coded bytes.Buffer
	plain.WriteString("行业,工单分区,工单号,设备类型,环节,事件序号,附件数,班次\n")
	coded.WriteString("资产组,动作码,排班码,业别码,业务顺位,编码域,清点件数,单据流水\n")
	a, b := csv.NewWriter(&plain), csv.NewWriter(&coded)
	for i := 0; i < 3+len(seed)%16; i++ {
		var v byte
		if len(seed) > 0 {
			v = seed[i%len(seed)]
		}
		id := strconv.Itoa(i / 2)
		partition := []string{"甲", "乙"}[i%2]
		for j := 0; j < 3; j++ {
			k := (j + int(v)) % 3
			step := []string{"班次交接", "运输交接", "交接归档"}[k]
			code := []string{"A10", "B32", "Z90"}[k]
			amount, shift, letter := "", "", ""
			if k == 2 {
				if v&1 == 0 {
					amount = strconv.Itoa(int(v >> 2))
				}
				if v&2 == 0 {
					shift, letter = "早班", "D"
				}
			}
			order := strconv.Itoa((k + 1) * 100)
			if a.Write([]string{"矿业", partition, id, "矿用运输车", step, order, amount, shift}) != nil ||
				b.Write([]string{"H7", code, letter, "K1", order, partition + "区", amount, "S-00" + id}) != nil {
				t.Fatal("CSV encoding")
			}
		}
	}
	a.Flush()
	b.Flush()
	if a.Error() != nil || b.Error() != nil {
		t.Fatal("CSV encoding")
	}
	want, q, e := Events(plain.Bytes())
	got, r, err := MappedEvents(coded.Bytes(), book)
	if e != nil || err != nil || q != r || !slices.Equal(got, want) || len(got) != 1 {
		t.Fatal("same orders gave different standard and coded projections", e, err)
	}
}
