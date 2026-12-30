package edge

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/bridge"
)

func FuzzEdgePolicyLoad(f *testing.F) {
	seeds := [][]byte{
		[]byte(``),
		[]byte(`{}`),
		[]byte(`{"schema_version":"defense-plan-v1.0"}`),
		[]byte(`{"schema_version":"defense-plan-v1.0","token_prefix":"hl","allowlist":["127.0.0.1/32","10.0.0.1","::1"],"uafg":{"findings":[{"finding_id":"F-1","disposition":"accepted","action_class":"virtual_patch","host":"app.internal","route_path":"/api/v1/items","param":"id","methods":["GET","POST"],"exploit_pattern":"(?i)union\\s+select"},{"finding_id":"F-2","disposition":"accepted","action_class":"shadow_divert","route_path":"/debug/config","vuln_type":"secret_leak"},{"finding_id":"F-3","disposition":"quarantined","action_class":"virtual_patch","route_path":"/ignored","exploit_pattern":"["}]}}`),
		[]byte(`{"schema_version":"defense-plan-v1.0","allowlist":["bad-cidr"]}`),
		[]byte(`{"schema_version":"defense-plan-v1.0","uafg":{"findings":[{"finding_id":"F-BAD","disposition":"accepted","action_class":"virtual_patch","route_path":"/x","exploit_pattern":"(?P<bad"}]}}`),
		[]byte{0xff, 0xfe, 0x00, '{', '}'},
	}
	for _, s := range seeds {
		f.Add(s)
	}

	// Also seed with a real bridge.Compile defense-plan.json if fixture is present.
	testdata := filepath.Join("..", "bridge", "testdata")
	if raw, err := bridge.LoadSources("", "", filepath.Join(testdata, "sample.generic.json")); err == nil {
		if res, err := bridge.Compile(raw, bridge.CompileOptions{}); err == nil && len(res.DefensePlanJSON) > 0 {
			f.Add(res.DefensePlanJSON)
		}
	}

	probeReq1 := httptest.NewRequest(http.MethodGet, "http://app.internal/api/v1/items?id=1+UNION+SELECT+1", nil)
	probeReq2 := httptest.NewRequest(http.MethodPost, "http://app.internal/debug/config?q=%3Cscript%3E", nil)

	f.Fuzz(func(t *testing.T, data []byte) {
		pol, err := LoadPolicyBytes(data)
		if err != nil {
			return
		}
		if pol == nil || pol.SchemaVersion == "" {
			t.Fatalf("LoadPolicyBytes returned nil policy or empty schema_version without error")
		}
		_ = pol.IsAllowlisted("127.0.0.1")
		_ = pol.IsAllowlisted("::ffff:10.0.0.1")
		for _, r := range pol.VirtualPatches {
			if r.ActionClass != bridge.ActionVirtualPatch {
				t.Fatalf("unexpected VirtualPatches action_class: %q", r.ActionClass)
			}
			_ = r.MatchesRequest(probeReq1)
			_ = r.MatchesRequest(probeReq2)
		}
		for _, r := range pol.ShadowDiverts {
			if r.ActionClass != bridge.ActionShadowDivert {
				t.Fatalf("unexpected ShadowDiverts action_class: %q", r.ActionClass)
			}
			_ = r.MatchesRequest(probeReq1)
			_ = r.MatchesRequest(probeReq2)
		}
	})
}
