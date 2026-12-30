package forge

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/internal/site"
)

func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return b
}

func assertNoOpSecLeaks(t *testing.T, label string, data []byte) {
	t.Helper()
	lower := strings.ToLower(string(data))
	for _, term := range []string{"helios", "hl_sid", "hlia", "ouroboros", "hlk"} {
		if strings.Contains(lower, term) {
			t.Fatalf("%s leaked forbidden OpSec term %q:\n%s", label, term, string(data))
		}
	}
}

func TestParseAndCompileAllFixtures(t *testing.T) {
	cases := []struct {
		file          string
		wantFormat    string
		wantMinLures  int
		wantDomain    string
		wantMinHosts  int
		wantSkipped   []string
		wantLookupHit string
	}{
		{
			file:          "sample-openapi3.json",
			wantFormat:    FormatOpenAPI,
			wantMinLures:  10,
			wantDomain:    "api.novapay.internal",
			wantMinHosts:  2,
			wantSkipped:   []string{"/", "/admin", "/api/v1/auth/login", "/api/v1/namespaces/{ns}/secrets", "/apis/apps/v1/namespaces/{ns}/deployments", "/graphql", "/latest/meta-data/iam/security-credentials", "/login", "/openapi.json", "/robots.txt"},
			wantLookupHit: "/api/v2/vault/secrets/sec-999",
		},
		{
			file:          "sample-swagger2.json",
			wantFormat:    FormatSwagger,
			wantMinLures:  8,
			wantDomain:    "wms.kestrel-ops.internal",
			wantMinHosts:  1,
			wantLookupHit: "/v2/orders/ORD-4242",
		},
		{
			file:          "sample-routes.txt",
			wantFormat:    FormatRoutes,
			wantMinLures:  6,
			wantDomain:    "api.cobalt-ship.internal",
			wantMinHosts:  2,
			wantSkipped:   []string{"/", "/api/v1/auth/exchange", "/api/v1/namespaces/prod/secrets", "/graphql", "/latest/meta-data", "/login", "/robots.txt"},
			wantLookupHit: "/api/v2/shipments/SHP-777",
		},
		{
			file:          "sample.har",
			wantFormat:    FormatHAR,
			wantMinLures:  8,
			wantDomain:    "api.meridian-fin.internal",
			wantMinHosts:  2,
			wantSkipped:   []string{"/graphql", "/login", "/robots.txt"},
			wantLookupHit: "/api/v2/vault/secrets/sec-arbitrary",
		},
		{
			file:          "sample-access.log",
			wantFormat:    FormatAccessLog,
			wantMinLures:  8,
			wantDomain:    "api.solaris-grid.internal",
			wantMinHosts:  2,
			wantSkipped:   []string{"/", "/api/v1/auth/login", "/robots.txt"},
			wantLookupHit: "/api/v2/vault/keys/key-arbitrary",
		},
	}

	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			raw := loadFixture(t, tc.file)

			specAuto, err := ParseAuto(raw)
			if err != nil {
				t.Fatalf("ParseAuto(%s): %v", tc.file, err)
			}
			if specAuto.Format != tc.wantFormat {
				t.Fatalf("format=%q, want %q", specAuto.Format, tc.wantFormat)
			}

			specExplicit, err := ParseFormat(raw, tc.wantFormat)
			if err != nil {
				t.Fatalf("ParseFormat(%s, %s): %v", tc.file, tc.wantFormat, err)
			}
			if len(specAuto.Endpoints) != len(specExplicit.Endpoints) {
				t.Fatalf("ParseAuto endpoints=%d != ParseFormat endpoints=%d", len(specAuto.Endpoints), len(specExplicit.Endpoints))
			}

			// Verify deterministic endpoint sorting by (Path, Method).
			for i := 1; i < len(specAuto.Endpoints); i++ {
				prev, cur := specAuto.Endpoints[i-1], specAuto.Endpoints[i]
				if prev.Path > cur.Path || (prev.Path == cur.Path && prev.Method >= cur.Method) {
					t.Fatalf("endpoints not strictly sorted at %d: %+v vs %+v", i, prev, cur)
				}
			}
			// Verify deterministic AuthScheme sorting by Name.
			for i := 1; i < len(specAuto.AuthSchemes); i++ {
				if specAuto.AuthSchemes[i-1].Name > specAuto.AuthSchemes[i].Name {
					t.Fatalf("auth schemes not sorted: %+v", specAuto.AuthSchemes)
				}
			}

			res1, err := Compile(specAuto, ForgeOptions{})
			if err != nil {
				t.Fatalf("Compile(%s): %v", tc.file, err)
			}
			res2, err := Compile(specExplicit, ForgeOptions{})
			if err != nil {
				t.Fatalf("Compile repeat(%s): %v", tc.file, err)
			}
			if !bytes.Equal(res1.ScenarioJSON, res2.ScenarioJSON) {
				t.Fatalf("Compile(%s) is not deterministic across runs", tc.file)
			}

			if len(res1.ScenarioJSON) > scene.MaxConfigBytes {
				t.Fatalf("ScenarioJSON size %d exceeds %d", len(res1.ScenarioJSON), scene.MaxConfigBytes)
			}
			assertNoOpSecLeaks(t, tc.file, res1.ScenarioJSON)

			// Validate directly with scene.Compile.
			w, err := scene.Compile(res1.ScenarioJSON)
			if err != nil {
				t.Fatalf("scene.Compile(%s): %v", tc.file, err)
			}
			if w.ID() != res1.CompiledWorld.ID() {
				t.Fatalf("world ID mismatch: %s vs %s", w.ID(), res1.CompiledWorld.ID())
			}
			if w.Domain() != tc.wantDomain {
				t.Fatalf("domain=%q, want %q", w.Domain(), tc.wantDomain)
			}
			if len(w.Hosts()) < tc.wantMinHosts {
				t.Fatalf("hosts=%v, want >= %d", w.Hosts(), tc.wantMinHosts)
			}
			if res1.ServicesCount < 2 || res1.ServicesCount > 16 {
				t.Fatalf("ServicesCount=%d, want 2..16", res1.ServicesCount)
			}
			if res1.LuresCount < tc.wantMinLures || res1.LuresCount > MaxLuresCap {
				t.Fatalf("LuresCount=%d, want %d..%d", res1.LuresCount, tc.wantMinLures, MaxLuresCap)
			}

			for _, wantSkip := range tc.wantSkipped {
				if !slices.Contains(res1.SkippedRoutes, wantSkip) {
					t.Errorf("expected %q in SkippedRoutes, got %v", wantSkip, res1.SkippedRoutes)
				}
			}

			if _, ok := w.LookupCustomLure(tc.wantLookupHit); !ok {
				t.Errorf("expected LookupCustomLure(%q) to match", tc.wantLookupHit)
			}

			// Verify every custom lure body template is valid compact JSON <= 2048 bytes.
			for _, lure := range w.CustomLures() {
				if len(lure.BodyTemplate) == 0 || len(lure.BodyTemplate) > 2048 {
					t.Errorf("lure %s body template len=%d out of bounds", lure.Path, len(lure.BodyTemplate))
				}
				if !json.Valid([]byte(lure.BodyTemplate)) {
					t.Errorf("lure %s body template is not valid JSON: %s", lure.Path, lure.BodyTemplate)
				}
				if lure.IssueToken {
					for _, ph := range []string{"{{TOKEN}}", "{{JWT}}", "{{DOMAIN}}", "{{SERVICE_ID}}", "{{SECRET_ID}}", "{{DEPTH}}"} {
						if !strings.Contains(lure.BodyTemplate, ph) {
							t.Errorf("high-value lure %s missing placeholder %s", lure.Path, ph)
						}
					}
				}
			}
		})
	}
}

func TestOpenAPI3SecurityAndServerVariables(t *testing.T) {
	raw := loadFixture(t, "sample-openapi3.json")
	spec, err := ParseOpenAPI(raw)
	if err != nil {
		t.Fatalf("ParseOpenAPI: %v", err)
	}
	if len(spec.Hosts) != 2 || spec.Hosts[0] != "api.novapay.internal" || spec.Hosts[1] != "partner.novapay.internal" {
		t.Fatalf("unexpected hosts: %v", spec.Hosts)
	}
	if len(spec.AuthSchemes) != 2 || spec.AuthSchemes[0].Name != "apiKeyHeader" || spec.AuthSchemes[1].Name != "bearerAuth" {
		t.Fatalf("unexpected auth schemes: %+v", spec.AuthSchemes)
	}

	authByPath := make(map[string]bool)
	for _, ep := range spec.Endpoints {
		authByPath[ep.Method+" "+ep.Path] = ep.Auth
	}
	if authByPath["GET /api/v2/catalog/products"] {
		t.Fatal("expected operation-level security:[] to set Auth=false")
	}
	if !authByPath["GET /api/v2/admin/export"] {
		t.Fatal("expected top-level security to inherit Auth=true")
	}
}

func TestParseBOMAndValidationErrors(t *testing.T) {
	// BOM + whitespace before OpenAPI JSON should succeed.
	bomDoc := append([]byte{0xEF, 0xBB, 0xBF, ' ', '\n'}, loadFixture(t, "sample-openapi3.json")...)
	if spec, err := ParseAuto(bomDoc); err != nil || spec.Format != FormatOpenAPI {
		t.Fatalf("BOM ParseAuto failed: spec=%+v err=%v", spec, err)
	}

	// Oversized input (> 4 MiB) must be rejected.
	tooBig := bytes.Repeat([]byte("/a\n"), (MaxInputBytes/3)+10)
	if _, err := ParseAuto(tooBig); err == nil {
		t.Fatal("expected error for input exceeding MaxInputBytes")
	}

	// Invalid UTF-8 must be rejected.
	if _, err := ParseAuto([]byte{0xff, 0xfe, 0xfd}); err == nil {
		t.Fatal("expected error for invalid UTF-8")
	}

	// Unknown JSON object must fail in ParseAuto (must NOT fall back to ParseRoutes).
	if _, err := ParseAuto([]byte(`{"hello":"world"}`)); err == nil {
		t.Fatal("expected error for unrecognized JSON document")
	}

	// Wrong Swagger version must fail.
	if _, err := ParseSwagger([]byte(`{"swagger":"1.2","paths":{"/x":{"get":{}}}}`)); err == nil {
		t.Fatal("expected error for swagger != 2.0")
	}

	// Wrong OpenAPI version must fail.
	if _, err := ParseOpenAPI([]byte(`{"openapi":"2.0","paths":{"/x":{"get":{}}}}`)); err == nil {
		t.Fatal("expected error for openapi != 3.x")
	}

	// Routes with 0 valid endpoints must fail.
	if _, err := ParseRoutes([]byte("# only comments\n\nnot a valid route line\n")); err == nil {
		t.Fatal("expected error for routes file with 0 valid endpoints")
	}

	// Unsupported format name must fail.
	if _, err := ParseFormat([]byte("GET /health\n"), "yaml"); err == nil {
		t.Fatal("expected error for unsupported format")
	}
}

func TestParamNormalizationAndReservedPaths(t *testing.T) {
	raw := []byte(`
# Reserved exact paths
GET /
GET /favicon.ico
GET /robots.txt
GET /sitemap.xml
GET /.env
GET /.git/config
GET /openapi.json
GET /swagger.json
GET /login
GET /admin
GET /mcp
GET /api/v1/mcp
GET /graphql
GET /api/graphql
GET /api/v1/graphql
GET /api/v1/auth
GET /latest/meta-data

# Reserved prefixes
POST /api/v1/auth/exchange
GET /latest/meta-data/ami-id
GET /api/v1/namespaces/{ns}/secrets
GET /apis/apps/v1/namespaces/{ns}/deployments

# Param normalization scenarios
GET /api/v2/orders/{orderId}
GET /api/v2/users
GET /api/v2/users/{userId}/keys
GET /{tenant}/config
GET /admin/{uid}
GET /api/v2/files
GET /api/v2/files/:slug
GET /api/v2/projects/:env/export
`)

	spec, err := ParseRoutes(raw)
	if err != nil {
		t.Fatalf("ParseRoutes: %v", err)
	}
	res, err := Compile(spec, ForgeOptions{})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	lurePaths := make(map[string]scene.CustomLure)
	for _, l := range res.Profile.CustomLures {
		lurePaths[l.Path] = l
	}

	// None of the reserved paths may appear as custom lures.
	for _, reserved := range []string{
		"/", "/favicon.ico", "/robots.txt", "/sitemap.xml", "/.env", "/.git/config",
		"/openapi.json", "/swagger.json", "/login", "/admin", "/mcp", "/api/v1/mcp",
		"/graphql", "/api/graphql", "/api/v1/graphql", "/api/v1/auth", "/latest/meta-data",
		"/api/v1/auth/exchange", "/latest/meta-data/ami-id",
		"/api/v1/namespaces/prod/secrets", "/apis/apps/v1/namespaces/prod/deployments",
	} {
		if _, exists := lurePaths[reserved]; exists {
			t.Errorf("reserved path %q unexpectedly emitted as custom lure", reserved)
		}
	}
	if len(res.SkippedRoutes) != 21 {
		t.Errorf("expected 21 skipped reserved routes, got %d: %v", len(res.SkippedRoutes), res.SkippedRoutes)
	}

	// 1. Static prefix preferred for /api/v2/orders/{orderId} -> /api/v2/orders
	if _, ok := lurePaths["/api/v2/orders"]; !ok {
		t.Errorf("expected static prefix lure /api/v2/orders, got %v", lurePaths)
	}
	if _, ok := res.CompiledWorld.LookupCustomLure("/api/v2/orders/98765"); !ok {
		t.Error("expected LookupCustomLure segment-prefix match on /api/v2/orders/98765")
	}

	// 2. Duplicate static prefix (/api/v2/users exists) -> /api/v2/users/1001/keys
	if _, ok := lurePaths["/api/v2/users"]; !ok {
		t.Error("expected static lure /api/v2/users")
	}
	if l, ok := lurePaths["/api/v2/users/1001/keys"]; !ok || !l.IssueToken {
		t.Errorf("expected concrete id substitution /api/v2/users/1001/keys with IssueToken=true, got %+v", l)
	}

	// 3. Empty static prefix /{tenant}/config -> /prod/config
	if l, ok := lurePaths["/prod/config"]; !ok || !l.IssueToken {
		t.Errorf("expected concrete tenant substitution /prod/config with IssueToken=true, got %+v", l)
	}

	// 4. Reserved static prefix /admin/{uid} -> /admin/1001
	if l, ok := lurePaths["/admin/1001"]; !ok || !l.IssueToken {
		t.Errorf("expected reserved-prefix concrete fallback /admin/1001 with IssueToken=true, got %+v", l)
	}

	// 5. Default fallback for non-env/non-id param when prefix duplicate: /api/v2/files/:slug -> /api/v2/files/default
	if _, ok := lurePaths["/api/v2/files/default"]; !ok {
		t.Errorf("expected default param substitution /api/v2/files/default, got keys=%v", lurePaths)
	}

	// 6. High-value trailing segment after param retains IssueToken=true even when reduced to static prefix /api/v2/projects
	if l, ok := lurePaths["/api/v2/projects"]; !ok || !l.IssueToken {
		t.Errorf("expected /api/v2/projects from /api/v2/projects/:env/export to have IssueToken=true, got %+v", l)
	}
}

func TestHighValuePrioritizationAndCapping(t *testing.T) {
	var b strings.Builder
	// 15 high-value routes
	highPaths := []string{
		"/api/v2/admin/panel",
		"/api/v2/audit/events",
		"/api/v2/auth/sessions",
		"/api/v2/backup/jobs",
		"/api/v2/billing/ledger",
		"/api/v2/config/flags",
		"/api/v2/credentials/list",
		"/api/v2/debug/vars",
		"/api/v2/deploy/targets",
		"/api/v2/export/csv",
		"/api/v2/iam/policies",
		"/api/v2/internal/metrics",
		"/api/v2/roles/matrix",
		"/api/v2/secrets/bundle",
		"/api/v2/vault/tokens",
	}
	for _, p := range highPaths {
		fmt.Fprintf(&b, "GET %s\n", p)
	}
	// 40 normal routes
	for i := 0; i < 40; i++ {
		fmt.Fprintf(&b, "GET /api/v2/catalog/item-%02d\n", i)
	}

	spec, err := ParseRoutes([]byte(b.String()))
	if err != nil {
		t.Fatalf("ParseRoutes: %v", err)
	}

	// Cap at 10 -> all 10 must be high-value with IssueToken=true.
	res10, err := Compile(spec, ForgeOptions{MaxLures: 10})
	if err != nil {
		t.Fatalf("Compile(max=10): %v", err)
	}
	if res10.LuresCount != 10 {
		t.Fatalf("LuresCount=%d, want 10", res10.LuresCount)
	}
	for _, l := range res10.Profile.CustomLures {
		if !l.IssueToken {
			t.Errorf("expected all top-10 lures to be high-value IssueToken=true, got %+v", l)
		}
	}

	// MaxLures > 32 must clamp to 32; all 15 high-value must precede the 17 normal lures.
	resCap, err := Compile(spec, ForgeOptions{MaxLures: 99})
	if err != nil {
		t.Fatalf("Compile(max=99): %v", err)
	}
	if resCap.LuresCount != MaxLuresCap {
		t.Fatalf("LuresCount=%d, want %d", resCap.LuresCount, MaxLuresCap)
	}
	for i := 0; i < len(highPaths); i++ {
		if !resCap.Profile.CustomLures[i].IssueToken {
			t.Errorf("lure[%d] (%s) expected IssueToken=true", i, resCap.Profile.CustomLures[i].Path)
		}
	}
	for i := len(highPaths); i < MaxLuresCap; i++ {
		l := resCap.Profile.CustomLures[i]
		if l.IssueToken {
			t.Errorf("normal lure[%d] (%s) expected IssueToken=false", i, l.Path)
		}
		if strings.Contains(l.BodyTemplate, "{{TOKEN}}") || strings.Contains(l.BodyTemplate, "{{JWT}}") {
			t.Errorf("normal lure[%d] (%s) must not embed token placeholders", i, l.Path)
		}
	}
}

func TestOpSecZeroLeakOnHostileSpec(t *testing.T) {
	hostile := []byte(`{
		"openapi": "3.0.3",
		"info": {
			"title": "Helios Ouroboros HLK API",
			"version": "1.0.0",
			"description": "Mentions helios, hl_sid, hlia, ouroboros, and hlk."
		},
		"servers": [
			{"url": "https://helios.ouroboros.internal"},
			{"url": "https://hlia.example.internal"}
		],
		"paths": {
			"/api/v2/helios/admin": {
				"get": {"summary": "Helios admin route", "tags": ["helios", "hlk"]}
			},
			"/api/v2/ouroboros/hl_sid": {
				"get": {"summary": "Ouroboros cookie route", "tags": ["ouroboros", "hlia"]}
			},
			"/api/v2/billing/export": {
				"get": {"summary": "Export billing records for Helios and HLK", "tags": ["billing"]}
			}
		}
	}`)

	spec, err := ParseOpenAPI(hostile)
	if err != nil {
		t.Fatalf("ParseOpenAPI hostile: %v", err)
	}
	res, err := Compile(spec, ForgeOptions{})
	if err != nil {
		t.Fatalf("Compile hostile: %v", err)
	}
	assertNoOpSecLeaks(t, "hostile-spec", res.ScenarioJSON)
	if _, err := scene.Compile(res.ScenarioJSON); err != nil {
		t.Fatalf("scene.Compile hostile output: %v", err)
	}
	if res.LuresCount != 1 || res.Profile.CustomLures[0].Path != "/api/v2/billing/export" {
		t.Fatalf("expected only safe route /api/v2/billing/export, got %+v", res.Profile.CustomLures)
	}
}

func TestSizeBudgetTrimming(t *testing.T) {
	// Construct a large spec with 32 max-length paths and verify Compile always stays <= 32 KiB.
	var b strings.Builder
	for i := 0; i < 40; i++ {
		seg := strings.Repeat("a", 90)
		fmt.Fprintf(&b, "GET /api/v2/admin/secret/%02d/%s\n", i, seg)
	}
	spec, err := ParseRoutes([]byte(b.String()))
	if err != nil {
		t.Fatalf("ParseRoutes: %v", err)
	}
	res, err := Compile(spec, ForgeOptions{})
	if err != nil {
		t.Fatalf("Compile large spec: %v", err)
	}
	if len(res.ScenarioJSON) > scene.MaxConfigBytes {
		t.Fatalf("ScenarioJSON size %d exceeds MaxConfigBytes %d", len(res.ScenarioJSON), scene.MaxConfigBytes)
	}
	if _, err := scene.Compile(res.ScenarioJSON); err != nil {
		t.Fatalf("scene.Compile large output: %v", err)
	}

	// Directly exercise marshalWithinBudget when a profile exceeds 32 KiB before trimming.
	oversized := res.Profile
	oversized.CustomLures = make([]scene.CustomLure, 32)
	bigBody := `{"status":"ok","domain":"{{DOMAIN}}","pad":"` + strings.Repeat("x", 1800) + `"}`
	for i := 0; i < 32; i++ {
		oversized.CustomLures[i] = scene.CustomLure{
			Path:         fmt.Sprintf("/api/v2/heavy/route-%02d", i),
			ContentType:  "application/json; charset=utf-8",
			BodyTemplate: bigBody,
			Category:     "api_lure",
		}
	}
	trimmedJSON, err := marshalWithinBudget(&oversized)
	if err != nil {
		t.Fatalf("marshalWithinBudget: %v", err)
	}
	if len(trimmedJSON) > scene.MaxConfigBytes {
		t.Fatalf("trimmed JSON size %d exceeds %d", len(trimmedJSON), scene.MaxConfigBytes)
	}
	if len(oversized.CustomLures) >= 32 {
		t.Fatalf("expected lowest-priority lures to be trimmed, still have %d", len(oversized.CustomLures))
	}
	if _, err := scene.Compile(trimmedJSON); err != nil {
		t.Fatalf("scene.Compile trimmed output: %v", err)
	}
}

func TestCompileOptionsAndValidationErrors(t *testing.T) {
	spec, err := ParseAuto(loadFixture(t, "sample-routes.txt"))
	if err != nil {
		t.Fatal(err)
	}

	res, err := Compile(spec, ForgeOptions{
		Domain:        "gateway.acme-corp.internal",
		Product:       "Acme Edge Gateway",
		Org:           "Acme Corp Security",
		CookieName:    "acme_sess",
		TokenPrefix:   "acm",
		ServerHeader:  "envoy/1.30.1",
		Seed:          9001,
		DeepLoopDepth: 6,
		EnableOrgMesh: true,
		MaxLures:      5,
	})
	if err != nil {
		t.Fatalf("Compile with overrides: %v", err)
	}
	w := res.CompiledWorld
	if w.Domain() != "gateway.acme-corp.internal" || w.Product() != "Acme Edge Gateway" ||
		w.Org() != "Acme Corp Security" || w.CookieName() != "acme_sess" ||
		w.TokenPrefix() != "acm" || w.ServerHeader() != "envoy/1.30.1" ||
		w.Seed() != 9001 || w.DeepLoopDepth() != 6 || res.LuresCount != 5 {
		t.Fatalf("overrides not applied: domain=%s product=%s org=%s cookie=%s prefix=%s server=%s seed=%d depth=%d lures=%d",
			w.Domain(), w.Product(), w.Org(), w.CookieName(), w.TokenPrefix(), w.ServerHeader(), w.Seed(), w.DeepLoopDepth(), res.LuresCount)
	}
	if !w.OrgMeshEnabled() {
		t.Fatal("expected OrgMeshEnabled=true")
	}

	// Explicit error cases.
	badOpts := []ForgeOptions{
		{DeepLoopDepth: 1},
		{DeepLoopDepth: 65},
		{MaxLures: -1},
		{Domain: "helios.internal"},
		{Domain: "bad..domain"},
		{Product: "Ouroboros Decoy"},
		{Org: "Helios Org"},
		{TokenPrefix: "hlk"},
		{TokenPrefix: "hlia"},
		{TokenPrefix: "A"},
		{CookieName: "hl_sid"},
		{CookieName: "_bad_"},
		{ServerHeader: "ouroboros/3.0"},
	}
	for i, opts := range badOpts {
		if _, err := Compile(spec, opts); err == nil {
			t.Errorf("case %d (%+v): expected error, got nil", i, opts)
		}
	}
	if _, err := Compile(nil, ForgeOptions{}); err == nil {
		t.Fatal("expected error for nil spec")
	}
}

func TestForgedScenarioServesLiveSiteLures(t *testing.T) {
	spec, err := ParseAuto(loadFixture(t, "sample-openapi3.json"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := Compile(spec, ForgeOptions{})
	if err != nil {
		t.Fatal(err)
	}

	store, err := engine.New(res.CompiledWorld, engine.Defaults(), engine.Options{
		InstanceSecret:   []byte("forge-integration-secret-0123456"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer store.Close()

	h := site.New(store)

	// 1. Hit high-value custom lure and verify minted HoneyToken + OpSec zero-leak.
	req := httptest.NewRequest(http.MethodGet, "http://api.novapay.internal/api/v2/admin/export", nil)
	req.RemoteAddr = "198.51.100.10:41234"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v2/admin/export status=%d body=%s", rec.Code, rec.Body.String())
	}
	assertNoOpSecLeaks(t, "live-response", rec.Body.Bytes())

	var payload struct {
		Status    string `json:"status"`
		Route     string `json:"route"`
		Domain    string `json:"domain"`
		ServiceID string `json:"service_id"`
		SecretID  string `json:"secret_id"`
		Depth     string `json:"depth"`
		Token     string `json:"token"`
		JWT       string `json:"jwt"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode forged lure response: %v\n%s", err, rec.Body.String())
	}
	if payload.Domain != "api.novapay.internal" || payload.Token == "" || payload.JWT == "" {
		t.Fatalf("unexpected forged lure payload: %+v", payload)
	}
	if !strings.HasPrefix(payload.Token, res.CompiledWorld.TokenPrefix()+"_") {
		t.Fatalf("minted token %q does not match token_prefix %q", payload.Token, res.CompiledWorld.TokenPrefix())
	}
	if tv := store.VerifyToken(payload.Token); !tv.Valid {
		t.Fatalf("minted token failed VerifyToken: %+v", tv)
	}

	// 2. Hit parameterized vault secret route with arbitrary concrete ID -> caught via segment-prefix match!
	req2 := httptest.NewRequest(http.MethodGet, "http://api.novapay.internal/api/v2/vault/secrets/arbitrary-id-999", nil)
	req2.RemoteAddr = "198.51.100.10:41235"
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("GET /api/v2/vault/secrets/arbitrary-id-999 status=%d", rec2.Code)
	}
	assertNoOpSecLeaks(t, "live-prefix-response", rec2.Body.Bytes())
	var payload2 map[string]any
	if err := json.Unmarshal(rec2.Body.Bytes(), &payload2); err != nil {
		t.Fatalf("decode prefix lure response: %v", err)
	}
	if tok, _ := payload2["token"].(string); tok == "" {
		t.Fatalf("expected prefix-matched vault lure to mint HoneyToken, got %v", payload2)
	}
}

func TestParseHARSecretStrippingAndNormalization(t *testing.T) {
	raw := loadFixture(t, "sample.har")
	spec, err := ParseHAR(raw)
	if err != nil {
		t.Fatalf("ParseHAR: %v", err)
	}
	if spec.Format != FormatHAR || spec.SpecVersion != "1.2" {
		t.Fatalf("unexpected HAR metadata: format=%q version=%q", spec.Format, spec.SpecVersion)
	}

	// Verify ALL 5 sensitive auth header types were inferred from header names alone.
	schemeNames := make([]string, len(spec.AuthSchemes))
	for i, s := range spec.AuthSchemes {
		schemeNames[i] = s.Name
	}
	for _, want := range []string{"authorization", "cookie", "proxy-authorization", "x-api-key", "x-auth-token"} {
		if !slices.Contains(schemeNames, want) {
			t.Fatalf("expected AuthScheme %q in %v", want, schemeNames)
		}
	}

	// Verify ZERO secret values from query params, headers, or postData entered Spec or ScenarioJSON.
	specJSON, err := json.Marshal(spec)
	if err != nil {
		t.Fatalf("marshal spec: %v", err)
	}
	res, err := Compile(spec, ForgeOptions{})
	if err != nil {
		t.Fatalf("Compile HAR: %v", err)
	}
	canaries := []string{
		"HAR_SECRET_BEARER_9999",
		"HAR_SECRET_COOKIE_8888",
		"HAR_SECRET_APIKEY_7777",
		"HAR_SECRET_AUTHTOK_6666",
		"HAR_SECRET_PROXY_5555",
		"HAR_SECRET_QUERY_4444",
		"HAR_SECRET_POSTDATA_3333",
		"mfn_sess",
		"format=csv",
	}
	for _, secret := range canaries {
		if bytes.Contains(specJSON, []byte(secret)) {
			t.Fatalf("HAR secret %q leaked into Spec JSON:\n%s", secret, string(specJSON))
		}
		if bytes.Contains(res.ScenarioJSON, []byte(secret)) {
			t.Fatalf("HAR secret %q leaked into ScenarioJSON:\n%s", secret, string(res.ScenarioJSON))
		}
	}

	// Verify dynamic path normalization (numeric, UUID, >=16 hex) AND preservation of v1/v2/s3.
	byKey := make(map[string]Endpoint, len(spec.Endpoints))
	for _, ep := range spec.Endpoints {
		byKey[ep.Method+" "+ep.Path] = ep
	}
	for _, wantKey := range []string{
		"GET /api/v2/accounts/{id}/balance",
		"GET /api/v2/vault/secrets/{id}",
		"GET /api/v2/audit/traces/{id}",
		"GET /api/v2/ledger/entries/{id}",
		"GET /api/v2/iam/roles/{id}",
		"GET /api/v1/s3/buckets/invoices",
	} {
		if _, ok := byKey[wantKey]; !ok {
			t.Fatalf("expected normalized endpoint %q in %+v", wantKey, byKey)
		}
	}
	// Accounts route appeared twice (once with Cookie, once without) -> Auth must merge to true.
	if !byKey["GET /api/v2/accounts/{id}/balance"].Auth {
		t.Fatal("expected merged Auth=true on GET /api/v2/accounts/{id}/balance")
	}
	if byKey["GET /api/v1/s3/buckets/invoices"].Auth {
		t.Fatal("expected Auth=false on unauthenticated GET /api/v1/s3/buckets/invoices")
	}

	// Verify URL userinfo secrets are never retained either.
	userinfoHAR := []byte(`{"log":{"version":"1.2","entries":[{"request":{"method":"GET","url":"https://svc:SUPER_USERINFO_PASS@api.vault.internal/api/v2/items/99?k=QUERY_SECRET","headers":[{"name":"Authorization","value":"Bearer HDR_SECRET"}]}}]}}`)
	uSpec, err := ParseHAR(userinfoHAR)
	if err != nil {
		t.Fatalf("ParseHAR userinfo: %v", err)
	}
	uBytes, _ := json.Marshal(uSpec)
	for _, secret := range []string{"SUPER_USERINFO_PASS", "QUERY_SECRET", "HDR_SECRET"} {
		if bytes.Contains(uBytes, []byte(secret)) {
			t.Fatalf("secret %q leaked from HAR userinfo/query/header: %s", secret, string(uBytes))
		}
	}
	if len(uSpec.Hosts) != 1 || uSpec.Hosts[0] != "api.vault.internal" {
		t.Fatalf("unexpected hosts from userinfo URL: %v", uSpec.Hosts)
	}
}

func TestNormalizeDynamicPathLexicalCases(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"/", "/"},
		{"/api/v1/s3/buckets/v2/items", "/api/v1/s3/buckets/v2/items"},
		{"/api/v2/users/0/profile", "/api/v2/users/{id}/profile"},
		{"/api/v2/users/987654321", "/api/v2/users/{id}"},
		{"/api/v2/docs/550e8400-e29b-41d4-a716-446655440000", "/api/v2/docs/{id}"},
		{"/api/v2/docs/550E8400-E29B-41D4-A716-446655440000/rev", "/api/v2/docs/{id}/rev"},
		{"/api/v2/objs/0123456789abcdef", "/api/v2/objs/{id}"},
		{"/api/v2/objs/0123456789ABCDEF01234567", "/api/v2/objs/{id}"},
		{"/api/v2/short/0123456789abcde", "/api/v2/short/0123456789abcde"},
		{"/api/v2/short/deadbeef", "/api/v2/short/deadbeef"},
		{"/api/v2/mixed/v1/123/s3/550e8400-e29b-41d4-a716-446655440000/abcdef0123456789", "/api/v2/mixed/v1/{id}/s3/{id}/{id}"},
	}
	for _, tc := range cases {
		if got := normalizeDynamicPath(tc.in); got != tc.want {
			t.Errorf("normalizeDynamicPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestParseAccessLogFormatsAndFrequencyTruncation(t *testing.T) {
	raw := loadFixture(t, "sample-access.log")
	spec, err := ParseAccessLog(raw)
	if err != nil {
		t.Fatalf("ParseAccessLog: %v", err)
	}
	if spec.Format != FormatAccessLog {
		t.Fatalf("format=%q, want %q", spec.Format, FormatAccessLog)
	}
	specJSON, _ := json.Marshal(spec)
	if bytes.Contains(specJSON, []byte("LOG_SECRET_QUERY_1111")) {
		t.Fatalf("query secret leaked into accesslog Spec: %s", string(specJSON))
	}
	if len(spec.Hosts) != 2 || spec.Hosts[0] != "api.solaris-grid.internal" || spec.Hosts[1] != "edge.solaris-grid.internal" {
		t.Fatalf("unexpected accesslog hosts: %v", spec.Hosts)
	}

	paths := make(map[string]bool, len(spec.Endpoints))
	for _, ep := range spec.Endpoints {
		paths[ep.Method+" "+ep.Path] = true
	}
	for _, want := range []string{
		"GET /api/v2/admin/users",
		"POST /api/v2/backup/snapshots/{id}",
		"GET /api/v2/vault/keys/{id}",
		"GET /api/v2/config/flags",
		"POST /api/v2/export/ledger",
		"GET /api/v2/telemetry/spans/{id}",
		"GET /api/v1/s3/archives/{id}",
		"PUT /api/v2/billing/invoices/{id}",
		"GET /api/v2/meters/readings",
	} {
		if !paths[want] {
			t.Fatalf("missing parsed accesslog endpoint %q in %v", want, paths)
		}
	}

	// Verify quoted User-Agent cannot spoof host=.
	spoofLog := []byte(`198.51.100.1 - - [30/Dec/2026:10:00:00 +0000] "GET /api/v2/health HTTP/1.1" 200 10 "-" "Mozilla/5.0 host=evil.attacker.example"`)
	spoofSpec, err := ParseAccessLog(spoofLog)
	if err != nil {
		t.Fatalf("ParseAccessLog spoof: %v", err)
	}
	if len(spoofSpec.Hosts) != 0 {
		t.Fatalf("User-Agent must not spoof host=, got %v", spoofSpec.Hosts)
	}

	// Verify frequency-based truncation at MaxEndpoints (512): emit 600 unique routes where
	// routes 100..611 (512 routes) have 3 hits each, while routes 000..099 have 1 hit each.
	// Only the 512 high-frequency routes must survive, sorted canonically!
	var buf strings.Builder
	for i := 0; i < 100; i++ {
		fmt.Fprintf(&buf, "198.51.100.1 - - [30/Dec/2026:10:00:00 +0000] \"GET /api/v2/low/route-%03d HTTP/1.1\" 200 10\n", i)
	}
	for i := 0; i < MaxEndpoints; i++ {
		for hit := 0; hit < 3; hit++ {
			fmt.Fprintf(&buf, "198.51.100.2 - - [30/Dec/2026:10:00:01 +0000] \"GET /api/v2/hot/route-%03d HTTP/1.1\" 200 10\n", i)
		}
	}
	capped, err := ParseAccessLog([]byte(buf.String()))
	if err != nil {
		t.Fatalf("ParseAccessLog capped: %v", err)
	}
	if len(capped.Endpoints) != MaxEndpoints {
		t.Fatalf("expected %d endpoints after frequency cap, got %d", MaxEndpoints, len(capped.Endpoints))
	}
	for i, ep := range capped.Endpoints {
		if !strings.HasPrefix(ep.Path, "/api/v2/hot/") {
			t.Fatalf("low-frequency route survived truncation at %d: %+v", i, ep)
		}
		if i > 0 && capped.Endpoints[i-1].Path >= ep.Path {
			t.Fatalf("capped endpoints not canonically sorted at %d", i)
		}
	}
}

func TestScenarioDiffAndFileGuards(t *testing.T) {
	spec1, err := ParseAuto(loadFixture(t, "sample.har"))
	if err != nil {
		t.Fatal(err)
	}
	baseRes, err := Compile(spec1, ForgeOptions{
		Domain:        "api.meridian-fin.internal",
		Product:       "Meridian Fin API",
		Org:           "Meridian Financial",
		TokenPrefix:   "mfn",
		Seed:          10101,
		DeepLoopDepth: 4,
		MaxLures:      8,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Identical scenarios -> HasChanges=false, BytesDelta=0.
	same, err := DiffScenarios(baseRes.ScenarioJSON, baseRes.ScenarioJSON)
	if err != nil {
		t.Fatalf("DiffScenarios identical: %v", err)
	}
	if same.HasChanges || same.BytesDelta != 0 || same.OldWorldID != same.NewWorldID {
		t.Fatalf("expected identical diff, got %+v", same)
	}
	if !strings.Contains(same.FormatText(), "No semantic changes detected") {
		t.Fatalf("unexpected identical FormatText:\n%s", same.FormatText())
	}

	// 2. Modified scenario: metadata, service add/remove/change, custom lure add/remove/change, OrgMesh hosts.
	var modProf scene.Profile
	if err := json.Unmarshal(baseRes.ScenarioJSON, &modProf); err != nil {
		t.Fatal(err)
	}
	modProf.Product = "Meridian Fin v2"
	modProf.TokenPrefix = "mfn2"
	modProf.CookieName = "mfn2_sid"
	modProf.DeepLoopDepth = 6
	modProf.Hosts = append(modProf.Hosts[:1], "vault.meridian-fin.internal")
	// Mutate first service, drop last service, add a new service.
	modProf.Services[0].Port = 9999
	removedSvc := modProf.Services[len(modProf.Services)-1].Slug
	modProf.Services = append(modProf.Services[:len(modProf.Services)-1], scene.ServiceSpec{
		Slug:    "settlement-bus",
		Name:    "Settlement Bus",
		Owner:   "settlement-eng",
		Port:    9450,
		Summary: "Coordinates inter-bank settlement batch queues.",
	})
	// Mutate first lure, drop last lure, add a new lure.
	modProf.CustomLures[0].Category = "custom_audit"
	removedLure := modProf.CustomLures[len(modProf.CustomLures)-1].Path
	modProf.CustomLures = append(modProf.CustomLures[:len(modProf.CustomLures)-1], scene.CustomLure{
		Path:         "/api/v2/settlement/keys",
		ContentType:  "application/json; charset=utf-8",
		BodyTemplate: `{"status":"ok","token":"{{TOKEN}}"}`,
		IssueToken:   true,
		Category:     "credential_lure",
	})
	modJSON, err := marshalJSONPretty(modProf)
	if err != nil {
		t.Fatal(err)
	}

	tmpDir := t.TempDir()
	oldFile := filepath.Join(tmpDir, "old.json")
	newFile := filepath.Join(tmpDir, "new.json")
	if err := os.WriteFile(oldFile, baseRes.ScenarioJSON, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newFile, modJSON, 0644); err != nil {
		t.Fatal(err)
	}

	diff, err := DiffScenarioFiles(oldFile, newFile)
	if err != nil {
		t.Fatalf("DiffScenarioFiles: %v", err)
	}
	if !diff.HasChanges {
		t.Fatal("expected HasChanges=true on modified scenario")
	}
	if diff.OldBytes != len(baseRes.ScenarioJSON) || diff.NewBytes != len(modJSON) || diff.BytesDelta != len(modJSON)-len(baseRes.ScenarioJSON) {
		t.Fatalf("unexpected byte counts: %+v", diff)
	}
	if !slices.Contains(diff.ServicesAdded, "settlement-bus") || !slices.Contains(diff.ServicesRemoved, removedSvc) || len(diff.ServicesChanged) != 1 {
		t.Fatalf("unexpected service diff: added=%v removed=%v changed=%+v", diff.ServicesAdded, diff.ServicesRemoved, diff.ServicesChanged)
	}
	if !slices.Contains(diff.LuresAdded, "/api/v2/settlement/keys") || !slices.Contains(diff.LuresRemoved, removedLure) || len(diff.LuresChanged) != 1 {
		t.Fatalf("unexpected lure diff: added=%v removed=%v changed=%+v", diff.LuresAdded, diff.LuresRemoved, diff.LuresChanged)
	}
	if !slices.Contains(diff.HostsAdded, "vault.meridian-fin.internal") || !slices.Contains(diff.HostsRemoved, "partner.meridian-fin.internal") {
		t.Fatalf("unexpected host diff: added=%v removed=%v", diff.HostsAdded, diff.HostsRemoved)
	}
	txt := diff.FormatText()
	for _, want := range []string{"Scenario Diff:", "Metadata product", "Services added", "Custom lures added", "Hosts added"} {
		if !strings.Contains(txt, want) {
			t.Fatalf("FormatText missing %q:\n%s", want, txt)
		}
	}

	// 3. Security guards: symlink rejection, oversized (>32 KiB) rejection, invalid scenario rejection.
	symPath := filepath.Join(tmpDir, "sym.json")
	if err := os.Symlink(oldFile, symPath); err != nil {
		t.Fatal(err)
	}
	if _, err := DiffScenarioFiles(symPath, newFile); err == nil {
		t.Fatal("DiffScenarioFiles must reject symlink input")
	}
	bigFile := filepath.Join(tmpDir, "big.json")
	if err := os.WriteFile(bigFile, bytes.Repeat([]byte(" "), scene.MaxConfigBytes+10), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := DiffScenarioFiles(oldFile, bigFile); err == nil {
		t.Fatal("DiffScenarioFiles must reject file exceeding scene.MaxConfigBytes")
	}
	badFile := filepath.Join(tmpDir, "bad.json")
	if err := os.WriteFile(badFile, []byte(`{"version":"bad"}`), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := DiffScenarioFiles(oldFile, badFile); err == nil {
		t.Fatal("DiffScenarioFiles must reject scenario failing scene.Compile")
	}
}
