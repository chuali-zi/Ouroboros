package forge

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func FuzzForgeParseAuto(f *testing.F) {
	for _, name := range []string{"sample-openapi3.json", "sample-swagger2.json", "sample-routes.txt"} {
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
		if len(spec.Endpoints) == 0 || len(spec.Endpoints) > MaxEndpoints {
			t.Fatalf("invalid endpoint count: %d", len(spec.Endpoints))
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
	})
}
