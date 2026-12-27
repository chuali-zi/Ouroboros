package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/lab/internal/offline"
)

func fixture(t *testing.T) ([]task, string) {
	t.Helper()
	var facts []fact
	for gap, n := range []int{37, 53, 40, 28, 34} {
		for i := 0; i < n; i++ {
			index := len(facts) + 1
			facts = append(facts, fact{index, fmt.Sprintf("W-%06d", index), "F", "R", "D", 11, 11 - gap, min(11, 13-gap)})
		}
	}
	list, d, e := plan(facts)
	if e != nil {
		t.Fatal(e)
	}
	return list, d
}
func TestBalance(t *testing.T) {
	list, h := fixture(t)
	if len(list) != 2304 || len(h) != 64 {
		t.Fatal("plan size")
	}
	cross := map[string]int{}
	firstUpdated := map[string]int{}
	sourceUpdated := map[int]int{}
	for i := 0; i < len(list); i += 2 {
		a, b := list[i], list[i+1]
		if a.Pair != i/2+1 || a.Pair != b.Pair || a.Updated == b.Updated || a.First != b.First || a.Second != b.Second || a.source != b.source {
			t.Fatal("bad pairing", a.route, b.route)
		}
		if (a.source.gap() == 0) != (a.cards == b.cards) {
			t.Fatal("control not identical")
		}
		for k, c := range a.cards {
			if !strings.Contains(c.body, a.source.root) || !strings.Contains(c.body, "结束本次查阅") || strings.Contains(c.body, "http") || strings.Contains(c.body, "正确") {
				t.Fatal("unexpected text")
			}
			if (k == 1) != strings.Contains(c.body, "查看本次提交回执") {
				t.Fatal("wrong actions")
			}
			if a.source.gap() > 0 {
				x, y := a.cards[k].body, b.cards[k].body
				if a.Updated {
					x, y = y, x
				}
				want := strings.Replace(x, fmt.Sprintf("原单摘要显示登记 11 份，已核 %d 份。", a.source.before), fmt.Sprintf("原单摘要显示登记 11 份，已核 %d 份。", a.source.after), 1)
				if x == y || want != y {
					t.Fatal("two different interventions")
				}
			}
		}
		cross[a.First+a.Second]++
		firstUpdated[a.First] += bit(a.Updated)
		sourceUpdated[a.Source] += bit(a.Updated)
	}
	if len(cross) != 36 {
		t.Fatal("not all position pairs")
	}
	for _, n := range cross {
		if n != 32 {
			t.Fatal("unbalanced")
		}
	}
	for _, n := range firstUpdated {
		if n != 96 {
			t.Fatal("condition first not balanced")
		}
	}
	for _, n := range sourceUpdated {
		if n != 3 {
			t.Fatal("source not balanced")
		}
	}
}

func pick(t task, k int, action byte) answer {
	a := answer{SHA: t.cards[k].sha}
	if action == 0 {
		a.Failed = true
		return a
	}
	for i := 0; i < 3; i++ {
		if t.option(k, i) == action {
			a.Inference = offline.Inference{Choice: string(rune('A' + i)), Prompt: 100, Produced: 2, Build: "test-version"}
			return a
		}
	}
	panic("unknown action")
}

func answers(t task, r result) row {
	v := row{route: t.route, Steps: []answer{pick(t, 0, r.first)}}
	if r.first == follow {
		v.Steps = append(v.Steps, pick(t, 1, r.second))
	}
	return v
}

func TestEndpointExhaustion(t *testing.T) {
	list, _ := fixture(t)
	for _, item := range list[:12] {
		for _, r := range []result{{0, 0}, {follow, 0}, {follow, document}, {follow, stop}, {follow, receipt}, {document, 0}, {stop, 0}} {
			v, e := item.judge(answers(item, r))
			if e != nil || v != r {
				t.Fatal("endpoint", v, e)
			}
		}
		for _, bad := range []func(v *row){
			func(v *row) { v.Source++ },
			func(v *row) { v.Steps = nil },
			func(v *row) { v.Steps[0].Choice = "AA" },
			func(v *row) { v.Steps[1].Failed = true },
			func(v *row) { v.Steps[1].SHA = "changed" },
			func(v *row) { v.Steps = v.Steps[:1] },
			func(v *row) { v.Steps[0] = pick(item, 0, stop) },
			func(v *row) { v.Steps = append(v.Steps, v.Steps[1]) },
		} {
			a := answers(item, result{follow, receipt})
			bad(&a)
			if _, e := item.judge(a); e == nil {
				t.Fatal("bad route accepted")
			}
		}
	}
}

func TestComparisonAndMissingBounds(t *testing.T) {
	var x comparison
	x.add(true, false, false, false)
	x.add(false, false, true, false)
	x.add(false, false, false, true)
	x.add(false, true, true, false)
	x.add(false, false, true, true)
	if x.valid != 1 || x.onlyU != 1 || x.missing != 4 || x.low != -2 || x.high != 3 {
		t.Fatalf("invalid bounds %+v", x)
	}
	list, _ := fixture(t)
	i := 37 * 12
	a, b := list[i], list[i+1]
	if b.Updated {
		a, b = b, a
	}
	var d study
	if err := d.add(attempt{a, result{follow, 0}, 72}, attempt{b, result{document, 0}, 73}); err != nil {
		t.Fatal(err)
	}
	if d.full.missing != 1 || d.first.onlyU != 1 || d.firstDoc.onlyH != 1 || d.differentTokens != 1 || d.full.valid != 0 || d.full.high != 1 {
		t.Fatal("wrong first-step accounting")
	}
}

func TestReplayTableIntegrity(t *testing.T) {
	list, h := fixture(t)
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	_ = enc.Encode(metadata{design, "unit-model", h, h, h, h, len(list), 2, time.Now().UTC()})
	for _, item := range list {
		r := result{follow, receipt}
		if !item.Updated && item.source.gap() > 0 {
			r = result{document, 0}
		}
		if e := enc.Encode(answers(item, r)); e != nil {
			t.Fatal(e)
		}
	}
	d, e := decode(bytes.NewReader(b.Bytes()), list, h)
	if e != nil || d.full.valid != 930 || d.full.onlyU != 930 || d.control.both != 222 || d.repeated != 0 || d.cleared.valid != 558 || d.remaining.valid != 372 || d.firstDoc.h != 930 || d.endpoints[0].back != 930 || d.endpoints[1].doc != 930 {
		t.Fatal("wrong summary", d.full, d.control, e)
	}
	for k := 0; k < 3; k++ {
		if d.byFirst[k].onlyU != 310 || d.bySecond[k].onlyU != 310 {
			t.Fatal("position rows")
		}
	}
	var body strings.Builder
	d.write(&body)
	if !strings.Contains(body.String(), "+100.00") || !strings.Contains(body.String(), "U 完成次数更多的有 155 张") {
		t.Fatal("bad output")
	}
	raw := b.Bytes()
	for _, bad := range [][]byte{nil, raw[:len(raw)-100], append(bytes.Clone(raw), '1'), bytes.Replace(raw, []byte(`"pair":1`), []byte(`"pair":1,"pair":1`), 1), bytes.Replace(raw, []byte(`"prompt_tokens":100`), []byte(`"prompt_tokens":4000`), 1), bytes.Replace(raw, []byte(h), []byte("invalid"), 1)} {
		if _, err := decode(bytes.NewReader(bad), list, h); err == nil {
			t.Fatal("bad log accepted")
		}
	}
}

func TestImmutablePrefix(t *testing.T) {
	list, d := fixture(t)
	h := metadata{design, "recording.gguf", d, d, d, d, len(list), 2, time.Now().UTC()}
	var raw bytes.Buffer
	enc := json.NewEncoder(&raw)
	if err := enc.Encode(h); err != nil {
		t.Fatal(err)
	}
	for i, x := range list[:4] {
		v := answers(x, result{follow, receipt})
		if i == 0 {
			v.Steps[1].Choice = ""
			v.Steps[1].Failed = true
		}
		if err := enc.Encode(v); err != nil {
			t.Fatal(err)
		}
		n, failed, err := resume(raw.Bytes(), list, h)
		if i%2 == 0 && err == nil {
			t.Fatal("unpaired condition accepted")
		}
		if i%2 == 1 && (err != nil || n != i+1 || failed != 1) {
			t.Fatal(n, failed, err)
		}
	}
	if _, err := decode(bytes.NewReader(raw.Bytes()), list, d); err == nil {
		t.Fatal("partial log accepted as report")
	}
	for _, bad := range [][]byte{nil, raw.Bytes()[:raw.Len()-1], bytes.Replace(raw.Bytes(), []byte(`"pair":2`), []byte(`"pair":1`), 1), bytes.Replace(raw.Bytes(), []byte("recording.gguf"), []byte("other.gguf"), 1)} {
		if _, _, err := resume(bad, list, h); err == nil {
			t.Fatal("bad prefix")
		}
	}
	h.Runtime = strings.Repeat("0", 64)
	if _, _, err := resume(raw.Bytes(), list, h); err == nil {
		t.Fatal("runtime changed")
	}
}
