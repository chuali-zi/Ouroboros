package main

import (
	"bytes"
	"regexp"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/tools/internal/browser"
)

func TestTrialAssets(t *testing.T) {
	page, err := assets.ReadFile("web/page.html")
	if err != nil {
		t.Fatal(err)
	}
	app, err := assets.ReadFile("web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`(?:el|put)\("([a-zA-Z]+)"[,)]`).FindAllSubmatch(app, -1) {
		if bytes.Count(page, []byte(`id="`+string(m[1])+`"`)) != 1 {
			t.Fatalf("control %s has no unique target", m[1])
		}
	}
	fake := []byte{0, 'a', 's', 'm', 1, 0, 0, 0}
	b, err := browser.Bundle(assets, fake, []byte("const testRuntime = true;"), []byte("Go <sample>"), [][]byte{[]byte("first"), []byte("second"), []byte("third")})
	if err != nil {
		t.Fatal(err)
	}
	html := string(b)
	for _, want := range []string{"connect-src 'none'", "default-src 'none'", "'wasm-unsafe-eval'", "Go &lt;sample&gt;", "moduleGzip=", "globalThis.visitRoom"} {
		if !strings.Contains(html, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, bad := range []string{"<script src", "fetch(", "XMLHttpRequest", "localStorage", "sessionStorage", "document.cookie", "innerHTML", "@CSS@", "@JS@", "@GO@", "@NOTICE@"} {
		if strings.Contains(html, bad) {
			t.Fatalf("unexpected %q", bad)
		}
	}
}
