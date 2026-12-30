package site

import (
	"strings"
	"testing"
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

