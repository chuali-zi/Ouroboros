package adapt

import (
	"fmt"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// The profile may name a class while none of the 24 synthetic cycles draw
// it. Read the actual visitor queue to check category coverage. The two
// synthetic line suffixes per category need not both occur.
func TestAllSupportedEquipmentReachesQueue(t *testing.T) {
	classes := []string{"排水泵组", "通风机组", "矿用运输车", "矿石输送线", "破碎设备", "提升设备", "采装设备"}
	var b strings.Builder
	b.WriteString("行业,工单号,设备类型\n")
	for i, name := range classes {
		for j := 0; j < 3; j++ {
			fmt.Fprintf(&b, "矿业,%d,%s\n", 3*i+j, name)
		}
	}
	template, err := Analyze([]byte(b.String()), "auto")
	if err != nil {
		t.Fatal(err)
	}
	for variant := 1; variant <= 100; variant++ {
		out, err := template.Render(variant)
		if err != nil {
			t.Fatalf("variant %d: %v", variant, err)
		}
		w, err := scene.Compile(out.Scenario)
		if err != nil {
			t.Fatal(err)
		}
		var ledger scene.Ledger
		seen := map[string]bool{}
		count := 0
		for page := 1; page <= out.Report.Roots; page++ {
			r, err := w.Prepare(&ledger, scene.Request{Kind: scene.Queue, Page: page}, 24)
			list := r.View.Listing
			if err != nil || list == nil || list.Page != page {
				t.Fatalf("variant %d, queue page %d: %v", variant, page, err)
			}
			for _, item := range list.Items {
				name, _, _ := strings.Cut(item.Asset, " · ")
				seen[name] = true
				count++
			}
			if page == list.Pages {
				break
			}
		}
		if count != out.Report.Roots || len(seen) != len(classes) {
			t.Errorf("variant %d: got %d/%d tickets in %d/%d equipment categories", variant, count, out.Report.Roots, len(seen), len(classes))
		}
		for _, name := range classes {
			if !seen[name] {
				t.Errorf("variant %d omitted %s", variant, name)
			}
		}
	}
}
