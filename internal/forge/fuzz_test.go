package forge

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func FuzzForgeParseAuto(f *testing.F) {
	for _, name := range []string{"sample-openapi3.json", "sample-swagger2.json", "sample-routes.txt", "sample.har", "sample-access.log"} {
		if b, err := os.ReadFile(filepath.Join("testdata", name)); err == nil {
			f.Add(b)
		}
	}
	f.Add([]byte(`{"openapi":"3.0.0","info":{"title":"Min"},"paths":{"/items/{id}":{"get":{}}}}`))
	f.Add([]byte(`{"swagger":"2.0","info":{"title":"Swag"},"host":"api.example.internal","basePath":"/v1","paths":{"/users":{"get":{}}}}`))
	f.Add([]byte("GET /api/v2/admin/config\nPOST /api/v2/users/:id\n"))
	f.Add([]byte("\xef\xbb\xbfGET https://helios.ouroboros.internal/api/v2/hlk/secret\nGET /api/v2/safe\n"))
	f.Add([]byte(`{"unknown":"json"}`))
	f.Add([]byte(`{`))
	f.Add([]byte(""))

	f.Fuzz(func(t *testing.T, data []byte) {
		spec, err := ParseAuto(data)
		if err != nil {
			return
		}
		assertForgedSpecInvariants(t, spec)
	})
}

func FuzzForgeParseHARAndAccessLog(f *testing.F) {
	for _, name := range []string{"sample.har", "sample-access.log"} {
		if b, err := os.ReadFile(filepath.Join("testdata", name)); err == nil {
			f.Add(b)
		}
	}
	seeds := [][]byte{
		[]byte(`{"log":{"version":"1.2","entries":[{"request":{"method":"GET","url":"https://api.example.internal/api/v2/users/42?token=TOPSECRET","headers":[{"name":"Authorization","value":"Bearer TOPSECRET"}]}}]}}`),
		[]byte(`{"log":{"version":"1.2","entries":[{"request":{"method":"POST","url":"https://helios.ouroboros.internal/api/v2/hlk/550e8400-e29b-41d4-a716-446655440000","headers":[{"name":"Cookie","value":"hl_sid=secret"}]}},{"request":{"method":"GET","url":"https://safe.example.internal/api/v2/orders/0123456789abcdef0123456789abcdef"}}]}}`),
		[]byte(`{"log":null}`),
		[]byte(`{"log":{"entries":[]}}`),
		[]byte(`198.51.100.1 - - [30/Dec/2026:10:00:00 +0000] "GET /api/v2/users/12345?secret=abc HTTP/1.1" 200 123`),
		[]byte(`api.example.internal 198.51.100.1 - - [30/Dec/2026:10:00:00 +0000] "POST /api/v1/s3/550e8400-e29b-41d4-a716-446655440000 HTTP/1.1" 200 123 "-" "curl/8.5" host="api.example.internal"`),
		[]byte(`[2026-12-30T10:00:00.000Z] "GET /api/v2/traces/0123456789abcdef HTTP/2" 200 - 0 100 5 4 "198.51.100.1" "ua \"escaped\"" "req-1" "api.example.internal:443" "10.0.0.1:8080"`),
		[]byte(`198.51.100.1 - - [30/Dec/2026:10:00:00 +0000] "GET /api/v2/../etc/passwd HTTP/1.1" 400 0`),
		[]byte(`"unterminated quote GET /api/v2/test HTTP/1.1`),
		[]byte(""),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if spec, err := ParseHAR(data); err == nil {
			if spec.Format != FormatHAR {
				t.Fatalf("ParseHAR returned format %q", spec.Format)
			}
			assertForgedSpecInvariants(t, spec)
		}
		if spec, err := ParseAccessLog(data); err == nil {
			if spec.Format != FormatAccessLog {
				t.Fatalf("ParseAccessLog returned format %q", spec.Format)
			}
			assertForgedSpecInvariants(t, spec)
		}
	})
}

func assertForgedSpecInvariants(t *testing.T, spec *Spec) {
	t.Helper()
	if len(spec.Endpoints) == 0 || len(spec.Endpoints) > MaxEndpoints {
		t.Fatalf("invalid endpoint count: %d", len(spec.Endpoints))
	}
	for _, ep := range spec.Endpoints {
		if strings.ContainsAny(ep.Path, "?#") {
			t.Fatalf("query or fragment leaked into endpoint path: %q", ep.Path)
		}
	}
	res, err := Compile(spec, ForgeOptions{})
	if err != nil {
		t.Fatalf("Compile failed on valid parsed spec (%s): %v", spec.Format, err)
	}
	if len(res.ScenarioJSON) > scene.MaxConfigBytes {
		t.Fatalf("ScenarioJSON size %d exceeds %d", len(res.ScenarioJSON), scene.MaxConfigBytes)
	}
	lower := strings.ToLower(string(res.ScenarioJSON))
	for _, term := range opsecForbiddenTerms {
		if strings.Contains(lower, term) {
			t.Fatalf("OpSec leak %q in compiled scenario JSON", term)
		}
	}
	if _, err := scene.Compile(res.ScenarioJSON); err != nil {
		t.Fatalf("scene.Compile rejected forged scenario: %v", err)
	}
}
