// Command studio creates a self-contained, offline scenario editor. Run from
// the repository root. It compiles the same scene rules to WebAssembly and
// embeds the matching Go runtime plus its BSD license. No server is started.
package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/tools/internal/artifact"
)

//go:embed web/*
var assets embed.FS

func encode(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
func hash(b []byte) string   { sum := sha256.Sum256(b); return "sha256-" + encode(sum[:]) }
func compiler() ([]byte, []byte, []byte, error) {
	tmp, e := os.MkdirTemp("", "ouroboros-studio-")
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
	cmd := exec.Command(filepath.Join(sdk, "bin", goName), "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", bin, "./tools/studio/wasm")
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

func assemble(wasm, js, notice []byte, presets [][]byte) ([]byte, error) {
	if !bytes.HasPrefix(wasm, []byte{0, 'a', 's', 'm'}) || len(js) == 0 || len(notice) == 0 || len(presets) != 3 {
		return nil, errors.New("invalid studio inputs")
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
		if _, e := scene.Compile(p); e != nil {
			return nil, e
		}
		data[i] = "'" + encode(p) + "'"
	}
	script := strings.ReplaceAll(string(js), "\r\n", "\n") + "\n;(()=>{\nconst templates=[" + strings.Join(data, ",") + "], moduleGzip='" + encode(packed.Bytes()) + "';\n" + files["app.js"] + "\n})();"
	if strings.Contains(strings.ToLower(script), "</script") {
		return nil, errors.New("unexpected runtime script boundary")
	}
	css := files["style.css"]
	out := strings.NewReplacer("@SCRIPT_HASH@", hash([]byte(script)), "@CSS_HASH@", hash([]byte(css)), "@JS@", script, "@CSS@", css, "@NOTICE@", html.EscapeString(string(notice)), "@GO@", html.EscapeString(runtime.Version())).Replace(files["page.html"])
	return []byte(out), nil
}

func run(out string) error {
	var presets [][]byte
	names := []string{"workshop", "observatory", "reading-room"}
	for _, name := range names {
		b, e := os.ReadFile(filepath.Join("config", name+".json"))
		if e != nil {
			return e
		}
		presets = append(presets, b)
	}
	wasm, js, notice, e := compiler()
	if e != nil {
		return e
	}
	body, e := assemble(wasm, js, notice, presets)
	if e != nil {
		return e
	}
	if strings.EqualFold(filepath.Ext(out), ".zip") {
		readme, e := os.ReadFile(filepath.Join("docs", "scenarios.md"))
		if e != nil {
			return e
		}
		files := []artifact.File{artifact.Regular("README.md", readme), artifact.Regular("studio.html", body), artifact.Regular("Go-LICENSE.txt", notice)}
		for i, p := range presets {
			files = append(files, artifact.Regular("config/"+names[i]+".json", p))
		}
		body, e = artifact.Pack(files)
		if e != nil {
			return e
		}
	}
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

func main() {
	out := flag.String("out", "studio.html", "new offline HTML file or .zip including presets and instructions")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if e := run(*out); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	fmt.Println("Offline studio", *out)
}
