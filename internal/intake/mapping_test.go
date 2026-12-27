package intake

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

func sampleBook(t testing.TB) []byte {
	t.Helper()
	v, err := os.ReadFile("../../examples/intake/mine-mapping.json")
	if err != nil {
		t.Fatal(err)
	}
	return v
}

const globalBook = `{"schema":"ouroboros-mapping-v1","scope":"global","columns":{"行业":"行业","工单号":"工单号","设备类型":"设备类型","环节":"环节","事件序号":"事件序号"}}`

func TestEquivalentMappedImport(t *testing.T) {
	p := sampleBook(t)
	raw := []byte(fixture(t, "codes"))
	before, prior := bytes.Clone(raw), bytes.Clone(p)
	standard, q, err := Events([]byte(fixture(t, "sequence")))
	if err != nil || q != (Quality{}) || len(standard) != 1 {
		t.Fatal("standard", q, err)
	}
	for _, x := range []struct{ input, profile []byte }{
		{raw, p},
		{bytes.ReplaceAll(bytes.ReplaceAll(raw, []byte("DEMO-01"), []byte("甲启001")), []byte("DEMO-02"), []byte("甲启1")), p},
		{bytes.ReplaceAll(raw, []byte("业务顺位"), []byte("新顺位")), bytes.ReplaceAll(p, []byte("业务顺位"), []byte("新顺位"))},
		{bytes.ReplaceAll(raw, []byte("A10"), []byte("接首")), bytes.ReplaceAll(p, []byte("A10"), []byte("接首"))},
		{append([]byte{0xef, 0xbb, 0xbf}, raw...), p},
		{bytes.Replace(raw, []byte("A10"), []byte("R8"), 1), bytes.Replace(p, []byte(`"A10":`), []byte(`"R8":"班次交接","A10":`), 1)},
	} {
		got, flags, e := MappedEvents(x.input, x.profile)
		if e != nil || flags != q || !slices.Equal(got, standard) {
			t.Fatal("coded and direct projections disagree", flags, e)
		}
	}
	if !bytes.Equal(raw, before) || !bytes.Equal(p, prior) {
		t.Fatal("caller-owned input modified")
	}

	// A map can bind only column names. Missing optional evidence is still
	// measured by the ordinary order-level check.
	plain := []byte(basic + ticket("001") + ticket("1") + ticket("0"))
	s, q, e := MappedEvents(plain, []byte(globalBook))
	c, wantQ, ce := Events(plain)
	if e != nil || ce != nil || !slices.Equal(s, c) || q != wantQ || !q.MissingLoad || !q.MissingShift {
		t.Fatal("identity map changed quality", q, e, ce)
	}
}

func TestInvalidBookNoResult(t *testing.T) {
	data := []byte(fixture(t, "codes"))
	good := string(sampleBook(t))
	chg := func(a, b string) string {
		t.Helper()
		if !strings.Contains(good, a) {
			t.Fatal("fixture not found")
		}
		return strings.Replace(good, a, b, 1)
	}
	for i, profile := range []string{
		"", "null", "[]", "{}", good + "{}", "\xef\xbb\xbf" + good, "\xff" + good, strings.Repeat(" ", MaxMapping) + good,
		chg(`"schema"`, `"Schema"`), chg("mapping-v1", "mapping-v2"),
		chg(`"codes"`, `"private":1,"codes"`), chg(`"scope"`, `"\u0073cope":"global","scope"`),
		chg("partitioned", "single"), chg("partitioned", "global"),
		chg(`"columns"`, `"columns":null,"bad"`), chg("编码域", "业别码"), chg("编码域", "编码域 "),
		chg("编码域", "工单号"), chg("单据流水", "P-PRIVATE"), chg("单据流水", strings.Repeat("a", 129)),
		chg("单据流水", `\ud800`), chg("设备类型", "备注"), chg("单据流水", `密\u0000文`),
		chg(`"A10"`, `"A10":"班次交接","\u004110"`), chg(`"A10"`, `"NA"`),
		chg(`"A10"`, `"NaN"`), chg(`"A10"`, `""`), chg(`"A10"`, `"\u200d隐"`),
		chg(`"A10"`, `"A10 ":"班次交接","A10"`),
		chg(`"班次交接"`, `"接班"`), chg(`"班次交接"`, `null`),
		chg(`"班次交接"`, `"P-PRIVATE"`), chg(`"班次交接"`, `"夜班"`),
		chg(`"K1"`, `"医疗"`), chg(`"K1"`, `"medical"`),
		chg(`"H7"`, `"转运车"`), chg(`"H7"`, `"医疗器械"`), chg(`"B32"`, `"归档"`),
		chg(`"codes": {`, `"codes": {"附件数":{"3":"3"},`),
	} {
		results, quality, err := MappedEvents(data, []byte(profile))
		if err == nil || results != nil || quality != (Quality{}) || strings.Contains(err.Error(), "P-PRIVATE") {
			t.Fatal(i, "invalid map accepted or echoed", err)
		}
	}
}

func TestCodebookRespectsOriginalMeaning(t *testing.T) {
	plain := []byte(basic + ticket("001") + ticket("1") + ticket("0"))
	// Unlike an unknown code, an existing industry, strong equipment
	// clue, or standard event label cannot be reassigned to a new use.
	for _, term := range []struct {
		role, source, target string
		want                 bool
	}{
		{"行业", "K1", "矿业", true}, {"行业", "mining", "矿业", true},
		{"行业", "医院", "矿业", false}, {"行业", "MEDICAL", "矿业", false},
		{"设备类型", "医用设备", "矿用运输车", false}, {"设备类型", "mine truck", "矿用运输车", true},
		{"环节", "出库前", "发运交接", true}, {"环节", "科室领用", "排水复核", false},
		{"环节", "首件检验", "运输交接", false}, {"班次", "夜班", "早班", false},
		{"设备类型", "矿卡", "排水泵组", false}, {"设备类型", "矿卡", "矿用运输车", true},
	} {
		if validCode(term.role, term.source, term.target) != term.want {
			t.Fatal(term.role, term.source)
		}
	}
	for _, name := range []string{"医疗设备类型", "矿区", "交接单号", "工单号"} {
		r := bytes.Replace(plain, []byte("设备类型"), []byte(name), 1)
		p := strings.Replace(globalBook, `"设备类型":"设备类型"`, `"设备类型":"`+name+`"`, 1)
		if got, _, err := MappedEvents(r, []byte(p)); err == nil || got != nil {
			t.Fatal("column conflict", name)
		}
	}
}

func TestCodebookRefusals(t *testing.T) {
	p := sampleBook(t)
	normal := fixture(t, "codes")
	for _, x := range []struct {
		before, after string
		want          error
	}{
		{"A10", "A10 ", errUnknown}, {"A10", "a10", errUnknown}, {"B32", "P-PRIVATE", errUnknown},
		{"K1", "矿业", errUnknown}, {"H7", "", errCategory}, {"Z90", "A10", errHistory},
		{"H7", "矿卡", errUnknown}, {"动作码", "P-PRIVATE", errRoles},
		{"D\n", "P-PRIVATE\n", errUnknown}, {"业别码", "编码域", errRoles},
	} {
		data := []byte(strings.Replace(normal, x.before, x.after, 1))
		got, q, err := MappedEvents(data, p)
		if !errors.Is(err, x.want) || got != nil || q != (Quality{}) || strings.Contains(err.Error(), "P-PRIVATE") {
			t.Fatal(x.before, err)
		}
	}
	for _, name := range []string{"NaN", "nan", "NAN", "nAn", "NA", "None", "nUlL", "unknown"} {
		for _, a := range []struct {
			value string
			want  error
		}{{"DEMO-02", errID}, {"甲", errPartition}} {
			text := strings.ReplaceAll(fixture(t, "sequence"), a.value, name)
			rejected(t, text, a.want)
			got, q, err := MappedEvents([]byte(strings.ReplaceAll(normal, a.value, name)), p)
			if !errors.Is(err, a.want) || got != nil || q != (Quality{}) {
				t.Fatal(err)
			}
		}
	}
}

func TestMappingBounds(t *testing.T) {
	normal := []byte(fixture(t, "codes"))
	var source map[string]any
	if err := json.Unmarshal(sampleBook(t), &source); err != nil {
		t.Fatal(err)
	}
	tables := source["codes"].(map[string]any)
	shifts := tables["班次"].(map[string]any)
	for i := 0; i < maxCodes-6; i++ {
		shifts[fmt.Sprint("D", i)] = "早班"
	}
	book, _ := json.Marshal(source)
	book = append(book, bytes.Repeat([]byte(" "), MaxMapping-len(book))...)
	if _, _, err := MappedEvents(normal, book); err != nil {
		t.Fatal(err)
	}
	if _, _, err := MappedEvents(normal, append(book, ' ')); err != errProfile {
		t.Fatal(err)
	}
	shifts["EXTRA"] = "早班"
	book, _ = json.Marshal(source)
	if _, _, err := MappedEvents(normal, book); err != errCodes {
		t.Fatal(err)
	}
}
