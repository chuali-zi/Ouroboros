package site

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func FuzzGraphQLParser(f *testing.F) {
	f.Add(`{ gatewayStatus { product domain } services { id } }`)
	f.Add(`{ __schema { queryType { name } mutationType { name } types { name fields { name } } } }`)
	f.Add(`query ReadSecret($id: ID! = "sec-kms-d0-0000") { s: secret(id: $id) { id revision status value } }`)
	f.Add(`mutation Rotate($id: ID!) { rotateSecret(id: $id) { id revision value access_token } }`)
	f.Add(`fragment F on Service { id slug } query Q { services { ...F ... on Service { port } } }`)
	f.Add(`query WithDirectives($ok: Boolean = true) { services @include(if: $ok) { id } }`)
	f.Add(`# comment line` + "\n" + `{ node(id: """block "string" """) { id } }`)
	f.Add(`{ node(id: "escaped\n\t\"\\\/\u0041") { id } }`)
	f.Add(`{ a(x: -123, y: 45.67e-2, z: [1, true, null, ENUM_VAL, {k: "v"}]) { id } }`)
	f.Add(`subscription { events { id } }`)
	f.Add(strings.Repeat("{a", 12) + strings.Repeat("}", 12))
	f.Add(strings.Repeat("a ", maxGraphQLTokens+20))
	f.Add(strings.Repeat("x", maxGraphQLBodyBytes+10))
	f.Add("")
	f.Add("\xef\xbb\xbf{ services { id } }")
	f.Add(`{ "unterminated`)
	f.Add(`{ ... }`)

	f.Fuzz(func(t *testing.T, query string) {
		doc, err := parseGraphQL(query)
		if err != nil {
			return
		}
		if doc == nil || len(doc.ops) == 0 {
			t.Fatalf("parseGraphQL returned nil doc or 0 operations without error for %q", query)
		}
	})
}

func FuzzS3ContinuationCursor(f *testing.F) {
	f.Add("")
	f.Add(encodeS3ContinuationCursor(31337, "helios-ops-vault-prod-01", 1))
	f.Add(encodeS3ContinuationCursor(31337, "helios-ops-vault-prod-01", 42))
	f.Add(encodeS3ContinuationCursor(99123, "kestrel-vault-01", maxS3CursorPage))
	f.Add("cDE6MDEyMzQ1Njc4OWFi")
	f.Add("cDA6MDEyMzQ1Njc4OWFi")
	f.Add("cC0xOjAxMjM0NTY3ODlhYg")
	f.Add("cDk5OTk5OTk5OjAxMjM0NTY3ODlhYg")
	f.Add("../../../etc/passwd")
	f.Add("<script>alert(1)</script>")
	f.Add(strings.Repeat("A", maxS3CursorBytes+32))
	f.Add("not+valid/base64==")
	f.Add("\x00\xff\xfe")

	f.Fuzz(func(t *testing.T, raw string) {
		page, tag, ok := parseS3ContinuationCursor(raw)
		if !ok {
			return
		}
		if page < 1 || page > maxS3CursorPage {
			t.Fatalf("parseS3ContinuationCursor(%q) returned out-of-range page=%d", raw, page)
		}
		if len(tag) != 12 || !isLowerHex(tag) {
			t.Fatalf("parseS3ContinuationCursor(%q) returned invalid tag=%q", raw, tag)
		}
		if len(raw) > maxS3CursorBytes {
			t.Fatalf("parseS3ContinuationCursor accepted oversized cursor len=%d", len(raw))
		}
	})
}

func FuzzAIGatewayRequest(f *testing.F) {
	w, err := scene.Compile(config.Default)
	if err != nil {
		f.Fatal(err)
	}
	l := engine.Defaults()
	l.DelayMin = 0
	l.DelayMax = 0
	now := time.Date(2026, 12, 30, 15, 0, 0, 0, time.UTC)
	store, err := engine.New(w, l, engine.Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("fuzz-aigw-secret-0123456789abcde"),
		DeterministicIDs: true,
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { _ = store.Close() })
	s := New(store)

	routes := []string{
		"/v1/models",
		"/v1/chat/completions",
		"/v1/files",
		"/api/v1/rag/collections",
		"/api/v1/rag/search",
	}
	methods := []string{
		http.MethodGet,
		http.MethodHead,
		http.MethodPost,
		http.MethodPut,
		http.MethodDelete,
	}

	f.Add(uint8(0), uint8(0), ``)
	f.Add(uint8(1), uint8(2), `{"model":"helios-ops-ops-70b-instruct","messages":[{"role":"user","content":"FUZZ_REFLECT_SENTINEL_X9Q"}]}`)
	f.Add(uint8(1), uint8(2), `{"model":"FUZZ_REFLECT_SENTINEL_X9Q","messages":[]}`)
	f.Add(uint8(1), uint8(2), `{bad-json`)
	f.Add(uint8(1), uint8(2), `[]`)
	f.Add(uint8(1), uint8(2), `{"model":"x","messages":[{"role":"user","content":"`+strings.Repeat("A", maxAIGatewayBodyBytes+128)+`"}]}`)
	f.Add(uint8(2), uint8(0), ``)
	f.Add(uint8(3), uint8(0), ``)
	f.Add(uint8(4), uint8(2), `{"collection":"FUZZ_REFLECT_SENTINEL_X9Q","query":"<script>FUZZ_REFLECT_SENTINEL_X9Q</script>","top_k":5}`)
	f.Add(uint8(4), uint8(2), strings.Repeat("q", maxAIGatewayBodyBytes+64))
	f.Add(uint8(4), uint8(0), ``)

	f.Fuzz(func(t *testing.T, routeIdx, methodIdx uint8, body string) {
		path := routes[int(routeIdx)%len(routes)]
		method := methods[int(methodIdx)%len(methods)]
		if len(body) > maxAIGatewayBodyBytes+256 {
			body = body[:maxAIGatewayBodyBytes+256]
		}
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.RemoteAddr = "198.51.100.77:55555"
		req.Header.Set("User-Agent", "fuzz-aigw/1.0")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)

		switch rec.Code {
		case http.StatusOK, http.StatusBadRequest, http.StatusMethodNotAllowed, http.StatusRequestEntityTooLarge:
		default:
			t.Fatalf("%s %s unexpected status %d: %s", method, path, rec.Code, rec.Body.String())
		}
		if method != http.MethodHead {
			var decoded map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
				t.Fatalf("%s %s returned non-JSON body (%d): %v", method, path, rec.Code, err)
			}
			if strings.Contains(rec.Body.String(), "FUZZ_REFLECT_SENTINEL_X9Q") {
				t.Fatalf("%s %s reflected untrusted input sentinel!", method, path)
			}
		}
	})
}

