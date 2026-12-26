// Package browser assembles self-contained WebAssembly pages for local tools.
package browser

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"errors"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func encode(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
func hash(b []byte) string   { sum := sha256.Sum256(b); return "sha256-" + encode(sum[:]) }

// Compile builds a local Go package and reads the matching runtime from the same SDK.
func Compile(pkg string) ([]byte, []byte, []byte, error) {
	tmp, e := os.MkdirTemp("", "ouroboros-browser-")
	if e != nil {
		return nil, nil, nil, e
	}
	defer os.RemoveAll(tmp)
	bin := filepath.Join(tmp, "preview.wasm")
	goName := "go"
	if runtime.GOOS == "windows" {
		goName += ".exe"
	}
	sdk := runtime.GOROOT()
	cmd := exec.Command(filepath.Join(sdk, "bin", goName), "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", bin, pkg)
	cmd.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm", "GOWORK=off", "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOPROXY=off", "GOFLAGS=")
	cmd.Stderr = os.Stderr
	if e = cmd.Run(); e != nil {
		return nil, nil, nil, e
	}
	b, e := os.ReadFile(bin)
	if e != nil {
		return nil, nil, nil, e
	}
	js, e := os.ReadFile(filepath.Join(sdk, "lib", "wasm", "wasm_exec.js"))
	if os.IsNotExist(e) {
		js, e = os.ReadFile(filepath.Join(sdk, "misc", "wasm", "wasm_exec.js"))
	}
	if e != nil {
		return nil, nil, nil, e
	}
	notice, e := os.ReadFile(filepath.Join(sdk, "LICENSE"))
	return b, js, notice, e
}

// Bundle uses embedded UI assets. Additional data are embedded only as base64.
func Bundle(assets embed.FS, wasm, js, notice []byte, presets [][]byte) ([]byte, error) {
	if !bytes.HasPrefix(wasm, []byte{0, 'a', 's', 'm'}) || len(js) == 0 || len(notice) == 0 || len(presets) == 0 {
		return nil, errors.New("invalid offline inputs")
	}
	files := map[string]string{}
	for _, name := range []string{"page.html", "style.css", "app.js"} {
		b, e := assets.ReadFile("web/" + name)
		if e != nil {
			return nil, e
		}
		files[name] = strings.ReplaceAll(string(b), "\r\n", "\n")
	}
	var packed bytes.Buffer
	w := gzip.NewWriter(&packed)
	if _, e := w.Write(wasm); e != nil {
		return nil, e
	}
	if e := w.Close(); e != nil {
		return nil, e
	}
	data := make([]string, len(presets))
	for i, p := range presets {
		data[i] = "'" + encode(p) + "'"
	}
	script := strings.ReplaceAll(string(js), "\r\n", "\n") + "\n;(()=>{\nconst templates=[" + strings.Join(data, ",") + "], moduleGzip='" + encode(packed.Bytes()) + "';\n" + files["app.js"] + "\n})();"
	if strings.Contains(strings.ToLower(script), "</script") {
		return nil, errors.New("unexpected runtime script boundary")
	}
	css := files["style.css"]
	if strings.Contains(strings.ToLower(css), "</style") {
		return nil, errors.New("unexpected style boundary")
	}
	out := strings.NewReplacer("@SCRIPT_HASH@", hash([]byte(script)), "@CSS_HASH@", hash([]byte(css)), "@JS@", script, "@CSS@", css, "@NOTICE@", html.EscapeString(string(notice)), "@GO@", html.EscapeString(runtime.Version())).Replace(files["page.html"])
	return []byte(out), nil
}

// WriteNew will not replace an existing user file.
func WriteNew(out string, body []byte) error {
	f, e := os.OpenFile(out, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0644)
	if e != nil {
		return e
	}
	_, e = f.Write(body)
	e = errors.Join(e, f.Close())
	if e != nil {
		_ = os.Remove(out)
		return e
	}
	return nil
}
