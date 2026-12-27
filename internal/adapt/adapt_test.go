package adapt

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func sample(t testing.TB, name string) []byte {
	t.Helper()
	b, e := os.ReadFile(filepath.Join("..", "..", "examples", "adapt", name))
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func build(t testing.TB, input []byte, options Options) Output {
	t.Helper()
	got, e := Generate(input, options)
	if e != nil {
		t.Fatal(e)
	}
	w, e := scene.Compile(got.Scenario)
	if e != nil || w.ID() != got.Report.Scenario || got.Report.Roots != 2*w.Count() || got.Report.Documents != got.Report.Roots*2*w.Depth() {
		t.Fatal("generated profile does not match report", e)
	}
	x := got.Report.Example
	if len(x.Children) < 2 || len(x.Counts) != len(x.Children)+1 || x.Counts[len(x.Counts)-1] != x.Listed {
		t.Fatal(x)
	}
	return got
}

func TestSampleProfiles(t *testing.T) {
	for _, c := range []struct {
		name, sector, first, exclude, order string
		roots, delta                        int
	}{
		{"mine-drainage.csv", "mining", "排水泵组", "矿用运输车|器械|科室|医院|采装", "班次交接,设备巡检,排水复核,检修复查,交接归档", 240, 2},
		{"mine-haulage.csv", "mining", "矿用运输车", "排水泵|器械|科室|医院|检修|通风", "班次交接,运输交接,设备巡检,交接归档", 192, 1},
		{"warehouse.csv", "logistics", "整托货位", "排水泵|器械|矿区|科室", "收货登记,上架核对,拣配复核,装箱复核,发运交接", 240, 2},
		{"equipment.json", "medical", "转运推车", "矿|排水泵|井下|拣货|处方|患者", "到库登记,科室领用,保养核对,归还复查,资产归档", 240, 1},
		{"factory.csv", "manufacturing", "冲压工位", "井下|采区|科室|医院|拣货", "生产领料,首件确认,工序巡检,成品复核,完工交接", 240, 2},
		{"mine-fields.json", "mining", "采区巡检设备", "排水泵|矿用运输车|医院|器械|科室", "班次交接,设备巡检,检修复查,交接归档", 192, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			o := build(t, sample(t, c.name), Options{})
			for _, s := range strings.Split(c.exclude+"|演练员工|演练站点|CASE-DEMO|DEMO-AREA|example.invalid|KIT-DEMO|演练后勤|TRAINING-|井下区域", "|") {
				if bytes.Contains(o.Scenario, []byte(s)) {
					t.Fatal("unexpected vocabulary", s)
				}
			}
			if o.Report.Code != c.sector || o.Report.Roots != c.roots {
				t.Fatal(o.Report)
			}
			var p scene.Profile
			if json.Unmarshal(o.Scenario, &p) != nil || p.Inventory.PerCheck != c.delta || !strings.Contains(p.Lines[0], c.first) {
				t.Fatal(p)
			}
			var titles []string
			for i, v := range p.Stages {
				titles = append(titles, v.Title)
				if !strings.Contains(v.Note, strings.TrimPrefix(v.Checks[0], "核对")) {
					t.Fatal("missing document connection")
				}
				if i > 0 && !strings.Contains(v.Note, strings.TrimPrefix(p.Stages[i-1].Checks[0], "核对")) {
					t.Fatal("broken predecessor")
				}
			}
			if strings.Join(titles, ",") != c.order || len(titles) != len(p.Trail.Stations) || len(titles) != len(p.Followup.Checks) {
				t.Fatal(titles)
			}
		})
	}
}

// A different employee, site, raw identifier, private note, row/column
// order, source format or exact count within a bin cannot change either
// file. Exact duplicate rows and shifting all ordinals are invariant too.
func TestPrivateValuesDoNotFlowToOutput(t *testing.T) {
	b := sample(t, "mine-drainage.csv")
	rows, e := csv.NewReader(bytes.NewReader(b)).ReadAll()
	if e != nil {
		t.Fatal(e)
	}
	want := build(t, b, Options{})
	for i := 0; i < 64; i++ {
		random := rand.New(rand.NewSource(int64(i + 103)))
		var blob []map[string]any
		for _, row := range rows[1:] {
			x := map[string]any{
				"mine_site": "SITE-PRIVATE", "mine_level": "ZONE-PRIVATE",
				"mine_work_order": fmt.Sprintf("ID#%d/%s", i, row[2]),
				"equipment_type":  "drainage pump", "shift": row[4],
				"step_no": int(row[5][0]-'0') + 4, "stage": row[6],
				"attachments": 13 + random.Intn(10000),
				"工作人员":        "STAFF-PRIVATE", "联系方式": "person@example.invalid",
				"备注": "医院 科室 诊断 注塑机 " + strings.Repeat(",", 128) + " <script>RAW-TAG</script>", "private": "do not print",
			}
			blob = append(blob, x)
			if random.Intn(3) == 0 {
				blob = append(blob, x)
			}
		}
		random.Shuffle(len(blob), func(i, j int) { blob[i], blob[j] = blob[j], blob[i] })
		raw, _ := json.Marshal(blob)
		got := build(t, raw, Options{})
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("private substitution changed output at %d", i)
		}
	}
}

func TestInsufficientConflictingAndInvalid(t *testing.T) {
	for i, r := range []struct {
		body, manual string
		err          error
	}{
		{"矿区,采区,员工姓名\n", "", ErrWeak},
		{"工单号,联系人,设备名称\n1,PRIVATE,矿用运输车\n", "", ErrWeak},
		{"工单号,联系人,设备名称\n1,PRIVATE,矿用运输车\n", "medical", ErrMixed},
		{"值班员工,备注\nPRIVATE,矿区井筒", "mining", ErrWeak},
		{"工单号,备注\n1,矿区井筒", "", ErrWeak},
		{"行业,工单号\n医疗,1\n矿业,2", "", ErrMixed},
		{"矿区,设备科,工单号\n", "mining", ErrMixed},
		{string(sample(t, "mixed-fields.json")), "", ErrMixed},
		{"矿区,工作面,行业\nX,Y,未收录行业", "", ErrUnsupported},
		{"矿区,工作面,行业\nX,Y,仓储物流", "", ErrMixed},
		{"矿区,工作面,设备类型\nX,Y,医疗器械", "", ErrMixed},
		{"矿区,工作面", "medical", ErrMixed},
		{"矿区,工作面", "xxunsupported", ErrOption},
		{"矿区,工作面,工单号,case_id", "", ErrFormat},
		{"矿区,工作面,工单号\n1,PRIVATE", "", ErrFormat},
		{"矿区,工作面\nx,\"PRIVATE", "", ErrFormat},
		{"{\"columns\":[\"矿区\",\"井口\"],\"data\":\"PRIVATE\"}", "", ErrFormat},
		{"[{\"行业\":\"矿业\",\"行业\":\"医院\"}]", "", ErrFormat},
		{"[{\"行业\":\"矿业\",\"备注\":{\"nested\":1}}]", "", ErrFormat},
		{"[{\"行业\":\"矿业\"}] {}", "", ErrFormat},
		{"[]", "", ErrFormat}, {"", "", ErrFormat}, {"\xff", "", ErrFormat}, {"矿区,\x00井口", "", ErrFormat},
		{"矿区,井口,备注\na,b," + strings.Repeat("n", MaxCell+1), "", ErrLimit},
		{"矿区,井口\n" + strings.Repeat("a,b\n", MaxRows+1), "", ErrLimit},
		{strings.Repeat(",", MaxBytes), "", ErrLimit},
		{strings.Repeat("x", MaxBytes+1), "", ErrLimit},
	} {
		o, err := Generate([]byte(r.body), Options{Sector: r.manual})
		if !errors.Is(err, r.err) || len(o.Scenario) != 0 || o.Report.Scenario != "" {
			t.Errorf("case %d: got %v; expected %v", i, err, r.err)
		}
	}
	if _, e := Generate(sample(t, "mine-drainage.csv"), Options{Variant: 10000}); e != ErrOption {
		t.Fatal(e)
	}
}

func TestValidInputModes(t *testing.T) {
	a := build(t, []byte("\xef\xbb\xbf矿区,工作面,工单号,备注\r\n甲,乙,1,\"医院,\n科室\"\r\n"), Options{})
	b := build(t, []byte("[{\"工单号\":1,\"矿区\":null,\"工作面\":\"\",\"备注\":false}]"), Options{})
	if !reflect.DeepEqual(a, b) {
		t.Fatal("format dependence")
	}
	if o := build(t, []byte("case_id,stage,sequence"), Options{Sector: "logistics"}); o.Report.Basis != methods[manual] {
		t.Fatal("manual not disclosed")
	}
	s := []byte("工单号,设备类型\n1,矿用自卸车\n2,矿用自卸车\n3,矿用自卸车")
	if o := build(t, s, Options{}); o.Report.Code != "mining" || o.Report.Basis != methods[supported] {
		t.Fatal(o.Report)
	}
	const schema = "矿区,巷道,设备类型\n"
	c := build(t, []byte(schema), Options{Variant: 7})
	d := build(t, []byte(schema), Options{Variant: 8})
	if c.Report.Scenario == d.Report.Scenario || c.Report.Code != d.Report.Code {
		t.Fatal("variant did not change synthetic ID space")
	}
}

func TestThresholdsAndRoutes(t *testing.T) {
	const head = "矿区,巷道,工单号,设备类型,环节,序号,附件数\n"
	entry := func(id string, step string) string {
		return fmt.Sprintf("x,x,%[1]s,排水泵,交接班,1,24\nx,x,%[1]s,排水泵,%[2]s,2,25\nx,x,%[1]s,排水泵,归档,3,26\n", id, step)
	}
	v := entry("a", "泵房巡检") + entry("b", "泵房巡检") + entry("c", "泵房巡检")
	for i, s := range []struct {
		rows                           string
		withAsset, withPath, withCount bool
	}{
		{strings.Repeat(entry("a", "泵房巡检"), 80), false, false, false},
		{v, true, true, true},
		{v + entry("d", "设备巡检"), true, true, true},
		{v + entry("d", "设备巡检") + entry("e", "设备巡检"), true, false, true},
		{v + "x,x,a,排水泵,检修,2,1\n", true, false, false},
		{strings.ReplaceAll(v, "泵房巡检", "泵房巡检PRIVATE"), true, false, true},
		{strings.ReplaceAll(v, "排水泵", "排水泵-PRIVATE"), false, true, true},
		{strings.ReplaceAll(v, "泵房巡检,2", "交接班,2"), true, false, true},
		{strings.ReplaceAll(v, "泵房巡检,2", "泵房巡检,0"), true, false, true},
	} {
		p, e := extract([]byte(head+s.rows), Options{})
		if e != nil || (p.Assets != 0) != s.withAsset || (p.Stages != (route{})) != s.withPath || (p.Load != 0) != s.withCount {
			t.Errorf("case %d %#v %v", i, p, e)
		}
	}
}

func FuzzAdapt(f *testing.F) {
	// Exercise every refusal that depends on a repeated record or an
	// explicit namespace, which mutations of single headers rarely hit.
	for _, sample := range []string{
		"工单号,矿区\n1,甲\n1,乙\n",
		"工单号,工单分区\n1,N/A\n",
		`[{"入库单号":"1"},{"出库单号":"1"}]`,
	} {
		f.Add([]byte(sample))
	}
	for _, v := range []string{"矿区,井口\n", "[{\"行业\":\"矿业\"}]", "{\"columns\":[\"科室\",\"院区\"]}", "工单号,设备名称\n1,x", "", ",,\""} {
		f.Add([]byte(v))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		o, e := Generate(raw, Options{})
		if e != nil {
			switch e {
			case ErrWeak, ErrLimit, ErrFormat, ErrMixed, ErrUnsupported, ErrMultiple, ErrConflict, ErrFragmented, ErrSite, ErrPartition, ErrReference:
			default:
				t.Fatal(e)
			}
			if !reflect.DeepEqual(o, Output{}) {
				t.Fatal("unexpected partial output on refusal")
			}
			return
		}
		if _, e = scene.Compile(o.Scenario); e != nil {
			t.Fatal(e)
		}
		p, e := Generate(raw, Options{})
		if e != nil || !reflect.DeepEqual(o, p) {
			t.Fatal("unstable")
		}
	})
}

func TestOnlyFinitePattern(t *testing.T) {
	var walk func(reflect.Type)
	walk = func(v reflect.Type) {
		switch v.Kind() {
		case reflect.Array:
			walk(v.Elem())
		case reflect.Struct:
			for i := 0; i < v.NumField(); i++ {
				walk(v.Field(i).Type)
			}
		case reflect.Uint8, reflect.Uint16, reflect.Bool:
		default:
			t.Fatalf("unexpected object passed to renderer: %v", v)
		}
	}
	walk(reflect.TypeOf(pattern{}))
	for _, d := range library {
		if len(d.assets) > maxAssets || len(d.steps) > maxPath || len(d.anchors) > 8 {
			t.Fatal("catalog out of bounds", d.code)
		}
		body := []byte("行业,工单号\n" + d.label + ",1\n")
		for _, variant := range []int{1, 2, 42, 9999} {
			a := build(t, body, Options{Variant: variant})
			b := build(t, body, Options{Variant: variant})
			if !reflect.DeepEqual(a, b) {
				t.Fatal("nondeterminism", d.code, variant)
			}
		}
	}
}

func BenchmarkSynthesis(b *testing.B) {
	data := sample(b, "mine-drainage.csv")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := Generate(data, Options{}); err != nil {
			b.Fatal(err)
		}
	}
}

func TestTemplateOutlivesErasedInput(t *testing.T) {
	raw := sample(t, "mine-haulage.csv")
	want := build(t, raw, Options{Variant: 9})
	s, e := Analyze(raw, "auto")
	if e != nil {
		t.Fatal(e)
	}
	clear(raw)
	got, e := s.Render(9)
	if e != nil || !reflect.DeepEqual(want, got) {
		t.Fatal("retained source dependency")
	}
	for _, n := range []int{-1, 0, 10000} {
		if _, e = s.Render(n); e != ErrOption {
			t.Fatal(e)
		}
	}
	if _, e = (Template{}).Render(1); e != ErrWeak {
		t.Fatal(e)
	}
	if _, e = (Output{}).Review(); e != ErrInternal {
		t.Fatal(e)
	}
}
