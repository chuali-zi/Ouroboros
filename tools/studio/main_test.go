package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func encode(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
func hash(b []byte) string   { h := sha256.Sum256(b); return "sha256-" + encode(h[:]) }
func between(t *testing.T, raw, first, last string) string {
	t.Helper()
	_, tail, ok := strings.Cut(raw, first)
	if !ok {
		t.Fatalf("missing %q", first)
	}
	body, _, ok := strings.Cut(tail, last)
	if !ok {
		t.Fatalf("missing %q", last)
	}
	return body
}

func TestOfflineBundle(t *testing.T) {
	var presets [][]byte
	for _, name := range []string{"workshop", "observatory", "reading-room"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "config", name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		presets = append(presets, b)
	}
	fake := []byte{0, 'a', 's', 'm', 1, 0, 0, 0}
	runtime := []byte("const example = 'sample'\r\n")
	notice := []byte("Go license <example> & contributors")
	b, err := assemble(fake, runtime, notice, presets)
	if err != nil {
		t.Fatal(err)
	}
	page := string(b)
	script := between(t, page, "<script>", "</script>")
	css := between(t, page, "<style>", "</style>")
	for _, s := range []string{"default-src 'none'", "connect-src 'none'", "script-src '" + hash([]byte(script)) + "' 'wasm-unsafe-eval'", "style-src '" + hash([]byte(css)) + "'", "Go license &lt;example&gt; &amp; contributors"} {
		if !strings.Contains(page, s) {
			t.Fatalf("missing %q", s)
		}
	}
	if strings.Count(page, "<script>") != 1 || strings.Count(page, "</script>") != 1 || strings.Contains(script, "\r") || strings.Contains(page, "unsafe-inline") || strings.Contains(page, "'unsafe-eval'") {
		t.Fatal("unexpected script or CSP")
	}
	for _, raw := range presets {
		if !strings.Contains(script, encode(raw)) {
			t.Fatal("preset edited during packing")
		}
	}
	packed, err := base64.StdEncoding.DecodeString(between(t, script, "moduleGzip='", "'"))
	if err != nil {
		t.Fatal(err)
	}
	z, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(z)
	if err != nil || z.Close() != nil || !bytes.Equal(out, fake) {
		t.Fatal("invalid WASM transport")
	}
	again, err := assemble(fake, runtime, notice, presets)
	if err != nil || !bytes.Equal(again, b) {
		t.Fatal("nondeterministic bundle")
	}
	for _, bad := range [][]byte{nil, []byte("test</ScRipt >")} {
		if _, err := assemble(fake, bad, notice, presets); err == nil {
			t.Fatal("bad runtime")
		}
	}
	if _, err := assemble(nil, runtime, notice, presets); err == nil {
		t.Fatal("bad WASM")
	}
	if _, err := assemble(fake, runtime, nil, presets); err == nil {
		t.Fatal("missing notice")
	}
	if _, err := assemble(fake, runtime, notice, presets[:2]); err == nil {
		t.Fatal("missing template")
	}
	presets[2] = []byte("{}")
	if _, err := assemble(fake, runtime, notice, presets); err == nil {
		t.Fatal("bad template")
	}
}

func TestBoundControlsExistOnce(t *testing.T) {
	page, err := assets.ReadFile("web/page.html")
	if err != nil {
		t.Fatal(err)
	}
	js, err := assets.ReadFile("web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, parts := range regexp.MustCompile(`(?:el|set|put)\("([a-zA-Z]+)"`).FindAllSubmatch(js, -1) {
		attr := `id="` + string(parts[1]) + `"`
		if bytes.Count(page, []byte(attr)) != 1 {
			t.Fatalf("missing or duplicate binding %s", attr)
		}
	}
}
