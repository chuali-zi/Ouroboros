package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/chuali-zi/Ouroboros/tools/internal/artifact"
	"github.com/chuali-zi/Ouroboros/tools/internal/browser"
)

// Only source-controlled build commands and config templates enter this pack.
// It deliberately excludes any snapshots, models or custom files on disk.
var browserTools = [][2]string{
	{"trial", "Ouroboros.html"},
	{"studio", "studio.html"},
	{"recap", "recap.html"},
}

func buildPage(tmp, tool, name string) (artifact.File, error) {
	sdk := "go"
	if runtime.GOOS == "windows" {
		sdk += ".exe"
	}
	dst := filepath.Join(tmp, name)
	cmd := exec.Command(filepath.Join(runtime.GOROOT(), "bin", sdk), "run", "-buildvcs=false", "./tools/"+tool, "-out", dst)
	cmd.Env = append(os.Environ(), "GOOS="+runtime.GOOS, "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off", "GOWORK=off", "GOFLAGS=")
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return artifact.File{}, fmt.Errorf("%s: %w", tool, err)
	}
	raw, err := os.ReadFile(dst)
	if err != nil {
		return artifact.File{}, err
	}
	for _, required := range []string{"connect-src 'none'", "moduleGzip='", "WebAssembly.instantiate", "sha256-", "</html>"} {
		if !bytes.Contains(raw, []byte(required)) {
			return artifact.File{}, fmt.Errorf("incomplete offline page %s", name)
		}
	}
	return artifact.Regular(name, raw), nil
}

func packWithChecks(files []artifact.File) ([]byte, error) {
	if len(files) == 0 {
		return nil, errors.New("empty bundle")
	}
	var sums strings.Builder
	for _, file := range files {
		if len(file.Data) == 0 || strings.ContainsAny(file.Name, "\n\r") {
			return nil, errors.New("unexpected bundle member")
		}
		fmt.Fprintf(&sums, "%s  %s\n", checksum(file.Data), file.Name)
	}
	return artifact.Pack(append(files, artifact.Regular("SHA256SUMS", []byte(sums.String()))))
}

func runBrowser(out string, review bool) error {
	tmp, err := os.MkdirTemp("", "ouroboros-offline-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	host := runtime.GOOS + "-" + runtime.GOARCH
	product := filepath.Join(tmp, executable(host))
	if err = build(host, product); err != nil {
		return err
	}
	if err = validate(host, product); err != nil {
		return err
	}
	demo, err := exec.Command(product, "demo", "-out", "-").Output()
	if err != nil {
		return err
	}
	var files []artifact.File
	for _, item := range browserTools {
		page, e := buildPage(tmp, item[0], item[1])
		if e != nil {
			return e
		}
		files = append(files, page)
	}
	files = append(files, artifact.Regular("observation.html", demo))
	for _, pair := range [][2]string{
		{"docs/trial.md", "README.md"},
		{"config/workshop.json", "config/workshop.json"},
		{"config/observatory.json", "config/observatory.json"},
		{"config/reading-room.json", "config/reading-room.json"},
		{filepath.Join(runtime.GOROOT(), "LICENSE"), "Go-LICENSE.txt"},
	} {
		b, e := os.ReadFile(pair[0])
		if e != nil {
			return e
		}
		files = append(files, artifact.Regular(pair[1], b))
	}
	name := "Ouroboros-offline.zip"
	if review {
		name = "Ouroboros-review.zip"
		files, err = reviewKit(tmp, files)
		if err != nil {
			return err
		}
	}
	archive, err := packWithChecks(files)
	if err != nil {
		return err
	}
	if err = os.Mkdir(out, 0755); err != nil {
		return err
	}
	if err = browser.WriteNew(filepath.Join(out, name), archive); err != nil {
		return err
	}
	fmt.Println(name)
	return browser.WriteNew(filepath.Join(out, "SHA256SUMS"), []byte(checksum(archive)+"  "+name+"\n"))
}
