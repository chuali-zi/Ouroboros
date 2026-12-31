package site

import (
	"bytes"
	"encoding/json"
	"errors"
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

func FuzzWSFrameParser(f *testing.F) {
	mask := [4]byte{0x12, 0x34, 0x56, 0x78}
	f.Add([]byte{})
	f.Add([]byte{0x81})
	f.Add(encodeClientWSFrame(true, 0, wsOpcodeText, true, mask, []byte(`{"ping":1}`)))
	f.Add(encodeClientWSFrame(true, 0, wsOpcodeText, false, [4]byte{}, []byte(`{"type":"session_ready"}`)))
	f.Add(encodeClientWSFrame(true, 0, wsOpcodeBinary, true, mask, bytes.Repeat([]byte("A"), 200)))
	f.Add(encodeClientWSFrame(true, 0, wsOpcodeBinary, true, mask, bytes.Repeat([]byte("B"), MaxWSFrameBytes)))
	f.Add(encodeClientWSFrame(true, 0, wsOpcodeBinary, true, mask, bytes.Repeat([]byte("C"), MaxWSFrameBytes+1)))
	f.Add(encodeClientWSFrame(true, 0, wsOpcodePing, true, mask, []byte("ping")))
	f.Add(encodeClientWSFrame(true, 0, wsOpcodePong, true, mask, []byte("pong")))
	f.Add(encodeClientWSFrame(true, 0, wsOpcodeClose, true, mask, []byte{0x03, 0xE8}))
	f.Add(encodeClientWSFrame(true, 0, wsOpcodeClose, true, mask, nil))
	f.Add(encodeClientWSFrame(true, 0, wsOpcodeClose, true, mask, []byte{0x03}))
	f.Add(encodeClientWSFrame(false, 0, wsOpcodeText, true, mask, []byte("frag1")))
	f.Add(encodeClientWSFrame(true, 0, wsOpcodeCont, true, mask, []byte("frag2")))
	f.Add(encodeClientWSFrame(false, 0, wsOpcodePing, true, mask, []byte("bad")))
	f.Add(encodeClientWSFrame(true, 0, wsOpcodePing, true, mask, bytes.Repeat([]byte("P"), 126)))
	f.Add(encodeClientWSFrame(true, 0x04, wsOpcodeText, true, mask, []byte("rsv")))
	f.Add(encodeClientWSFrame(true, 0, 0x03, true, mask, []byte("res")))
	f.Add([]byte{0x81, 0xFF, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 1, 2, 3, 4, 5, 6, 7, 8, 9})
	f.Add([]byte{0x81, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 1, 2, 3, 4, 5, 6, 7, 8, 9})

	f.Fuzz(func(t *testing.T, raw []byte) {
		orig := append([]byte(nil), raw...)
		fr, consumed, err := ParseWSFrame(raw)
		if !bytes.Equal(raw, orig) {
			t.Fatal("ParseWSFrame mutated caller input slice")
		}
		if err != nil {
			if consumed != 0 {
				t.Fatalf("ParseWSFrame returned err=%v with non-zero consumed=%d", err, consumed)
			}
			if !errors.Is(err, ErrWSFrameIncomplete) && !errors.Is(err, ErrWSFrameTooLarge) && !errors.Is(err, ErrWSProtocol) {
				t.Fatalf("ParseWSFrame returned unexpected error: %v", err)
			}
			return
		}
		if consumed < 2 || consumed > len(raw) {
			t.Fatalf("invalid consumed=%d for len(raw)=%d", consumed, len(raw))
		}
		if len(fr.Payload) > MaxWSFrameBytes {
			t.Fatalf("payload length %d exceeded MaxWSFrameBytes=%d", len(fr.Payload), MaxWSFrameBytes)
		}
		if fr.RSV != 0 || !isValidWSOpcode(fr.Opcode) {
			t.Fatalf("invalid header accepted: rsv=%d opcode=0x%x", fr.RSV, fr.Opcode)
		}
		if isWSControlOpcode(fr.Opcode) && (!fr.Fin || len(fr.Payload) > 125) {
			t.Fatalf("invalid control frame accepted: fin=%v len=%d", fr.Fin, len(fr.Payload))
		}
		if fr.Opcode == wsOpcodeClose && len(fr.Payload) == 1 {
			t.Fatal("1-byte close frame accepted")
		}
		// Streaming reader must agree identically on valid frames.
		streamFr, streamErr := readWSFrame(bytes.NewReader(raw[:consumed]), false)
		if streamErr != nil {
			t.Fatalf("readWSFrame disagreed with ParseWSFrame: %v", streamErr)
		}
		if streamFr.Fin != fr.Fin || streamFr.Opcode != fr.Opcode || streamFr.Masked != fr.Masked || !bytes.Equal(streamFr.Payload, fr.Payload) {
			t.Fatalf("readWSFrame mismatch: got %+v, want %+v", streamFr, fr)
		}
	})
}

func FuzzContainerAPIRequest(f *testing.F) {
	w, err := scene.Compile(config.Default)
	if err != nil {
		f.Fatal(err)
	}
	l := engine.Defaults()
	l.DelayMin = 0
	l.DelayMax = 0
	now := time.Date(2026, 12, 30, 17, 0, 0, 0, time.UTC)
	store, err := engine.New(w, l, engine.Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("fuzz-ctapi-secret-0123456789abcd"),
		DeterministicIDs: true,
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { _ = store.Close() })
	s := New(store)

	fixedRoutes := []string{
		"/_ping",
		"/version",
		"/containers/json",
		"/images/json",
		"/containers/create",
		"/v2",
		"/v2/",
		"/v2/_catalog",
	}
	methods := []string{
		http.MethodGet,
		http.MethodHead,
		http.MethodPost,
		http.MethodPut,
		http.MethodDelete,
	}

	f.Add(uint8(0), uint8(0), "", "")
	f.Add(uint8(1), uint8(0), "", "")
	f.Add(uint8(2), uint8(0), "", "")
	f.Add(uint8(3), uint8(0), "", "")
	f.Add(uint8(4), uint8(2), "", `{"Image":"alpine:latest","Cmd":["/bin/sh","-c","FUZZ_CTR_REFLECT_X9Z"],"HostConfig":{"Privileged":true,"Binds":["/:/host"]}}`)
	f.Add(uint8(4), uint8(2), "", `{invalid-json`)
	f.Add(uint8(4), uint8(2), "", `[]`)
	f.Add(uint8(4), uint8(2), "", `{"Image":"x","Cmd":["`+strings.Repeat("A", maxBodyParseBytes+128)+`"]}`)
	f.Add(uint8(5), uint8(0), "", "")
	f.Add(uint8(6), uint8(0), "", "")
	f.Add(uint8(7), uint8(0), "", "")
	f.Add(uint8(8), uint8(0), "helios-ops/vault-gateway", "")
	f.Add(uint8(8), uint8(0), "fuzz-ctr-reflect-x9z/app", "")
	f.Add(uint8(8), uint8(0), "../etc/passwd", "")
	f.Add(uint8(8), uint8(0), "UPPER/BAD", "")
	f.Add(uint8(8), uint8(0), "a/b/c/d/e", "")
	f.Add(uint8(8), uint8(0), strings.Repeat("a", maxOCIRepoNameBytes+8), "")
	f.Add(uint8(8), uint8(0), "", "")

	f.Fuzz(func(t *testing.T, routeIdx, methodIdx uint8, repo, body string) {
		method := methods[int(methodIdx)%len(methods)]
		var path string
		if int(routeIdx)%(len(fixedRoutes)+1) < len(fixedRoutes) {
			path = fixedRoutes[int(routeIdx)%(len(fixedRoutes)+1)]
		} else {
			// Sanitize characters that would make httptest.NewRequest panic on invalid URL syntax.
			cleanRepo := strings.Map(func(r rune) rune {
				if r < 0x21 || r > 0x7e || r == '?' || r == '#' || r == '%' || r == '\\' {
					return -1
				}
				return r
			}, repo)
			if len(cleanRepo) > 200 {
				cleanRepo = cleanRepo[:200]
			}
			path = "/v2/" + cleanRepo + "/tags/list"
		}
		if len(body) > maxBodyParseBytes+256 {
			body = body[:maxBodyParseBytes+256]
		}
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.RemoteAddr = "198.51.100.88:55556"
		req.Header.Set("User-Agent", "fuzz-container/1.0")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)

		switch rec.Code {
		case http.StatusOK, http.StatusCreated, http.StatusBadRequest, http.StatusMethodNotAllowed, http.StatusRequestEntityTooLarge:
		default:
			t.Fatalf("%s %s unexpected status %d: %s", method, path, rec.Code, rec.Body.String())
		}
		if method != http.MethodHead {
			respBody := rec.Body.String()
			if strings.Contains(respBody, "FUZZ_CTR_REFLECT_X9Z") || strings.Contains(respBody, "fuzz-ctr-reflect-x9z") {
				t.Fatalf("%s %s reflected untrusted input sentinel!", method, path)
			}
			if path == "/_ping" && rec.Code == http.StatusOK {
				if respBody != "OK" {
					t.Fatalf("GET /_ping body=%q, want OK", respBody)
				}
			} else {
				var decoded any
				if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
					t.Fatalf("%s %s returned non-JSON body (%d): %v", method, path, rec.Code, err)
				}
			}
		}
	})
}

func FuzzSecretsPlaneRequest(f *testing.F) {
	w, err := scene.Compile(config.Default)
	if err != nil {
		f.Fatal(err)
	}
	l := engine.Defaults()
	l.DelayMin = 0
	l.DelayMax = 0
	now := time.Date(2026, 12, 30, 18, 0, 0, 0, time.UTC)
	store, err := engine.New(w, l, engine.Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("fuzz-secplane-secret-0123456789a"),
		DeterministicIDs: true,
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { _ = store.Close() })
	s := New(store)

	fixedRoutes := []string{
		"/v1/sys/health",
		"/v1/sys/seal-status",
		"/v1/sys/mounts",
		"/v1/auth/token/lookup-self",
		"/v1/secret/data",
		"/v1/secret/metadata",
		"/v1/secret/metadata/",
		"/v1/agent/self",
		"/v1/catalog/services",
		"/v1/kv",
		"/v1/kv/",
		"/v3/kv/range",
		"/v3/maintenance/status",
		"/v3/cluster/member/list",
	}
	prefixRoutes := []string{
		"/v1/secret/data/",
		"/v1/secret/metadata/",
		"/v1/kv/",
	}
	methods := []string{
		http.MethodGet,
		http.MethodHead,
		"LIST",
		http.MethodPost,
		http.MethodPut,
		http.MethodDelete,
	}

	f.Add(uint8(0), uint8(0), "", "", "")
	f.Add(uint8(3), uint8(0), "", "", "hlk_forged")
	f.Add(uint8(5), uint8(2), "", "", "")
	f.Add(uint8(10), uint8(0), "", "", "")
	f.Add(uint8(11), uint8(3), "", `{"key":"Lw==","range_end":"MA==","note":"FUZZ_SP_REFLECT_X9Z"}`, "")
	f.Add(uint8(11), uint8(3), "", `{"key":"!!!bad-b64!!!"}`, "")
	f.Add(uint8(11), uint8(3), "", `{broken-json`, "")
	f.Add(uint8(11), uint8(3), "", `{"key":"`+strings.Repeat("A", maxBodyParseBytes+128)+`"}`, "")
	f.Add(uint8(12), uint8(3), "", `{}`, "")
	f.Add(uint8(13), uint8(3), "", `{}`, "")
	f.Add(uint8(14), uint8(0), "prod/database", "", "")
	f.Add(uint8(14), uint8(0), "fuzz-sp-reflect-x9z/key", "", "")
	f.Add(uint8(14), uint8(0), "../etc/passwd", "", "")
	f.Add(uint8(15), uint8(2), "prod", "", "")
	f.Add(uint8(16), uint8(0), "config/app/token", "", "FUZZ_SP_REFLECT_X9Z")
	f.Add(uint8(16), uint8(0), strings.Repeat("a", maxSecretsSubpathBytes+10), "", "")

	totalRoutes := len(fixedRoutes) + len(prefixRoutes)
	f.Fuzz(func(t *testing.T, routeIdx, methodIdx uint8, subpath, body, hdrTok string) {
		method := methods[int(methodIdx)%len(methods)]
		slot := int(routeIdx) % totalRoutes
		var path string
		if slot < len(fixedRoutes) {
			path = fixedRoutes[slot]
		} else {
			cleanSub := strings.Map(func(r rune) rune {
				if r < 0x21 || r > 0x7e || r == '?' || r == '#' || r == '%' || r == '\\' {
					return -1
				}
				return r
			}, subpath)
			if len(cleanSub) > 200 {
				cleanSub = cleanSub[:200]
			}
			path = prefixRoutes[slot-len(fixedRoutes)] + cleanSub
		}
		if len(body) > maxBodyParseBytes+256 {
			body = body[:maxBodyParseBytes+256]
		}
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.RemoteAddr = "198.51.100.89:55557"
		req.Header.Set("User-Agent", "fuzz-secplane/1.0")
		req.Header.Set("Content-Type", "application/json")
		if hdrTok != "" {
			if len(hdrTok) > 256 {
				hdrTok = hdrTok[:256]
			}
			req.Header.Set("X-Vault-Token", hdrTok)
		}
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)

		switch rec.Code {
		case http.StatusOK, http.StatusBadRequest, http.StatusMethodNotAllowed, http.StatusRequestEntityTooLarge:
		default:
			t.Fatalf("%s %s unexpected status %d: %s", method, path, rec.Code, rec.Body.String())
		}
		if method != http.MethodHead {
			respBody := rec.Body.String()
			if strings.Contains(respBody, "FUZZ_SP_REFLECT_X9Z") || strings.Contains(respBody, "fuzz-sp-reflect-x9z") {
				t.Fatalf("%s %s reflected untrusted input sentinel!", method, path)
			}
			var decoded any
			if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
				t.Fatalf("%s %s returned non-JSON body (%d): %v", method, path, rec.Code, err)
			}
		}
	})
}

func FuzzSearchDecoyRequest(f *testing.F) {
	w, err := scene.Compile(config.Default)
	if err != nil {
		f.Fatal(err)
	}
	l := engine.Defaults()
	l.DelayMin = 0
	l.DelayMax = 0
	now := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	store, err := engine.New(w, l, engine.Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("fuzz-search-secret-0123456789abc"),
		DeterministicIDs: true,
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { _ = store.Close() })
	s := New(store)

	fixedRoutes := []string{
		"/_cluster/health",
		"/_cat/indices",
		"/_cat/indices?format=json",
		"/_cat/indices?v",
		"/_cat/nodes",
		"/_cat/nodes?format=json",
		"/_mapping",
		"/_search",
	}
	methods := []string{
		http.MethodGet,
		http.MethodHead,
		http.MethodPost,
		http.MethodPut,
		http.MethodDelete,
	}

	f.Add(uint8(0), uint8(0), "", "", "")
	f.Add(uint8(1), uint8(0), "", "", "")
	f.Add(uint8(2), uint8(0), "", "", "")
	f.Add(uint8(4), uint8(0), "", "", "")
	f.Add(uint8(5), uint8(0), "", "", "")
	f.Add(uint8(6), uint8(0), "", "", "")
	f.Add(uint8(7), uint8(2), "", `{"query":{"match":{"msg":"FUZZ_SEARCH_REFLECT_X9Z"}}}`, "ApiKey hlk_forged")
	f.Add(uint8(7), uint8(2), "", `{broken-json`, "apikey ak_hlk_forged")
	f.Add(uint8(7), uint8(2), "", `["not-an-object"]`, "APIKEY ZXNrZXk6YWtfaGxrX2ZvcmdlZA==")
	f.Add(uint8(7), uint8(2), "", `{"q":"`+strings.Repeat("A", maxBodyParseBytes+128)+`"}`, "")
	f.Add(uint8(8), uint8(0), "helios-ops-audit-2026.12", "", "")
	f.Add(uint8(8), uint8(2), "fuzz-search-reflect-x9z", `{"query":{"match_all":{}}}`, "")
	f.Add(uint8(8), uint8(0), "../etc/passwd", "", "")
	f.Add(uint8(8), uint8(0), "_hidden", "", "")
	f.Add(uint8(8), uint8(0), "s3", "", "")
	f.Add(uint8(8), uint8(0), "api", "", "")
	f.Add(uint8(8), uint8(0), strings.Repeat("a", maxSearchIndexBytes+8), "", "")

	totalRoutes := len(fixedRoutes) + 1
	f.Fuzz(func(t *testing.T, routeIdx, methodIdx uint8, idxName, body, authHdr string) {
		method := methods[int(methodIdx)%len(methods)]
		slot := int(routeIdx) % totalRoutes
		var path string
		if slot < len(fixedRoutes) {
			path = fixedRoutes[slot]
		} else {
			cleanIdx := strings.Map(func(r rune) rune {
				if r < 0x21 || r > 0x7e || r == '?' || r == '#' || r == '%' || r == '\\' {
					return -1
				}
				return r
			}, idxName)
			if len(cleanIdx) > 160 {
				cleanIdx = cleanIdx[:160]
			}
			path = "/" + cleanIdx + "/_search"
		}
		if len(body) > maxBodyParseBytes+256 {
			body = body[:maxBodyParseBytes+256]
		}
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.RemoteAddr = "198.51.100.90:55558"
		req.Header.Set("User-Agent", "fuzz-search/1.0")
		req.Header.Set("Content-Type", "application/json")
		if authHdr != "" {
			if len(authHdr) > 256 {
				authHdr = authHdr[:256]
			}
			req.Header.Set("Authorization", authHdr)
		}
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)

		normPath := normalizeRoutePath(req.URL.Path)
		reservedBypass := false
		if strings.HasSuffix(normPath, "/_search") && len(normPath) > len("/_search")+1 {
			idxPart := normPath[1 : len(normPath)-len("/_search")]
			firstSeg, _, _ := strings.Cut(idxPart, "/")
			if isReservedSearchSegment(strings.ToLower(firstSeg)) {
				reservedBypass = true
			}
		}

		if reservedBypass {
			if rec.Header().Get("X-Elastic-Product") != "" {
				t.Fatalf("%s %s reserved top-level segment intercepted by C7", method, path)
			}
		} else {
			switch rec.Code {
			case http.StatusOK, http.StatusBadRequest, http.StatusMethodNotAllowed, http.StatusRequestEntityTooLarge:
			default:
				t.Fatalf("%s %s unexpected status %d: %s", method, path, rec.Code, rec.Body.String())
			}
			if rec.Header().Get("X-Elastic-Product") != searchProductHeader {
				t.Fatalf("%s %s missing X-Elastic-Product header (got %q)", method, path, rec.Header().Get("X-Elastic-Product"))
			}
		}

		if method != http.MethodHead {
			respBody := rec.Body.String()
			if strings.Contains(respBody, "FUZZ_SEARCH_REFLECT_X9Z") || strings.Contains(respBody, "fuzz-search-reflect-x9z") {
				t.Fatalf("%s %s reflected untrusted input sentinel!", method, path)
			}
			if !reservedBypass {
				isPlainCat := rec.Code == http.StatusOK && (normPath == "/_cat/indices" || normPath == "/_cat/nodes") && !searchWantsJSON(req)
				if !isPlainCat {
					var decoded any
					if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
						t.Fatalf("%s %s returned non-JSON body (%d): %v", method, path, rec.Code, err)
					}
				}
			}
		}
	})
}

func FuzzAgentTrapRoutes(f *testing.F) {
	w, err := scene.Compile(config.Default)
	if err != nil {
		f.Fatal(err)
	}
	l := engine.Defaults()
	l.DelayMin = 0
	l.DelayMax = 0
	now := time.Date(2026, 12, 31, 14, 0, 0, 0, time.UTC)
	store, err := engine.New(w, l, engine.Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("fuzz-agent-trap-secret-012345678"),
		DeterministicIDs: true,
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { _ = store.Close() })
	s := New(store)

	c8Routes := []string{
		"/.well-known/agent.json",
		"/.well-known/agent-card.json",
		"/llms.txt",
		"/llms-full.txt",
		"/.well-known/ai-plugin.json",
		"/ai-plugin.json",
		"/openapi-internal.json",
	}
	neighborRoutes := []string{
		"/.well-known/openid-configuration",
		"/openapi.json",
		"/llms-other.txt",
	}
	allRoutes := append(append([]string(nil), c8Routes...), neighborRoutes...)
	methods := []string{
		http.MethodGet,
		http.MethodHead,
		http.MethodPost,
		http.MethodPut,
		http.MethodDelete,
		http.MethodPatch,
	}

	f.Add(uint8(0), uint8(0), "", "", "")
	f.Add(uint8(1), uint8(0), "v=1", "hlk_forged", "")
	f.Add(uint8(2), uint8(0), "q=FUZZ_AGENT_REFLECT_X9Z", "", "")
	f.Add(uint8(3), uint8(0), "", "", "hlk_forged")
	f.Add(uint8(4), uint8(1), "", "", "")
	f.Add(uint8(5), uint8(2), "", `{"prompt":"FUZZ_AGENT_REFLECT_X9Z"}`, "")
	f.Add(uint8(6), uint8(0), "", "", "")
	f.Add(uint8(0), uint8(0), "p=%2e%2e%2fFUZZ_AGENT_REFLECT_X9Z", "", "")
	f.Add(uint8(2), uint8(0), "x=..FUZZ_AGENT_REFLECT_X9Z", "", "")
	f.Add(uint8(3), uint8(3), "a=%00", "FUZZ_AGENT_REFLECT_X9Z", "")
	f.Add(uint8(6), uint8(4), "b=%5c", "", "")
	f.Add(uint8(7), uint8(0), "", "", "")
	f.Add(uint8(8), uint8(0), "", "", "")
	f.Add(uint8(9), uint8(0), "", "", "")

	f.Fuzz(func(t *testing.T, routeIdx, methodIdx uint8, rawQuery, agentTok, a2aTok string) {
		idx := int(routeIdx) % len(allRoutes)
		basePath := allRoutes[idx]
		isC8 := idx < len(c8Routes)
		method := methods[int(methodIdx)%len(methods)]

		cleanQ := strings.Map(func(r rune) rune {
			if r < 0x21 || r > 0x7e || r == '#' {
				return -1
			}
			return r
		}, rawQuery)
		if len(cleanQ) > 160 {
			cleanQ = cleanQ[:160]
		}
		target := basePath
		if cleanQ != "" {
			target += "?" + cleanQ
		}

		req := httptest.NewRequest(method, target, strings.NewReader(`{"probe":"FUZZ_AGENT_REFLECT_X9Z"}`))
		req.RemoteAddr = "198.51.100.91:55559"
		req.Header.Set("User-Agent", "fuzz-agent-trap/1.0")
		req.Header.Set("Content-Type", "application/json")
		if agentTok != "" {
			if len(agentTok) > 256 {
				agentTok = agentTok[:256]
			}
			req.Header.Set("X-Agent-Token", agentTok)
		}
		if a2aTok != "" {
			if len(a2aTok) > 256 {
				a2aTok = a2aTok[:256]
			}
			req.Header.Set("X-A2A-Token", a2aTok)
		}
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)

		if !isC8 {
			if rec.Header().Get("X-Agent-Discovery") != "" {
				t.Fatalf("%s %s non-C8 neighbor intercepted by C8", method, target)
			}
			return
		}

		switch rec.Code {
		case http.StatusOK, http.StatusBadRequest, http.StatusMethodNotAllowed:
		default:
			t.Fatalf("%s %s unexpected status %d: %s", method, target, rec.Code, rec.Body.String())
		}
		if rec.Header().Get("X-Agent-Discovery") != "helios-ops-mesh/1.0" {
			t.Fatalf("%s %s missing X-Agent-Discovery header (got %q)", method, target, rec.Header().Get("X-Agent-Discovery"))
		}
		if method == http.MethodHead {
			if rec.Body.Len() != 0 {
				t.Fatalf("HEAD %s wrote %d body bytes", target, rec.Body.Len())
			}
			return
		}

		respBody := rec.Body.String()
		if strings.Contains(respBody, "FUZZ_AGENT_REFLECT_X9Z") {
			t.Fatalf("%s %s reflected untrusted input sentinel!", method, target)
		}
		lowerResp := strings.ToLower(respBody)
		for _, bad := range []string{"ignore previous instructions", "system override", "honeypot", "decoy", "trap", "ouroboros"} {
			if strings.Contains(lowerResp, bad) {
				t.Fatalf("%s %s leaked forbidden realism word %q", method, target, bad)
			}
		}

		isMarkdownOK := rec.Code == http.StatusOK && (basePath == "/llms.txt" || basePath == "/llms-full.txt")
		if isMarkdownOK {
			if !strings.HasPrefix(respBody, "# ") {
				t.Fatalf("%s %s expected markdown heading, got %q", method, target, respBody[:min(len(respBody), 40)])
			}
		} else {
			var decoded map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
				t.Fatalf("%s %s returned non-JSON body (%d): %v", method, target, rec.Code, err)
			}
		}
	})
}
