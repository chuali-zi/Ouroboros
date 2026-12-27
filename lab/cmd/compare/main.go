package main

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
)

//go:embed page.html
var page []byte

//go:embed app.js
var script []byte

//go:embed style.css
var css []byte

func integrity(data []byte) []byte {
	digest := sha256.Sum256(data)
	return []byte("sha256-" + base64.StdEncoding.EncodeToString(digest[:]))
}

func render(files fs.FS, choice string) ([]byte, error) {
	selected := studies
	if choice != "all" {
		selected = []string{choice}
	}
	dataset, e := load(files, selected)
	if e != nil {
		return nil, e
	}
	data, e := json.Marshal(dataset)
	if e != nil {
		return nil, e
	}
	// encoding/json escapes HTML delimiters even inside the non-executable
	// JSON element. The viewer uses textContent for all variable text.
	marker := []byte("<!--RECORDED-CHOICES-->")
	if bytes.Count(page, marker) != 1 || bytes.ContainsAny(data, "<>&") {
		return nil, errors.New("invalid embedding")
	}
	out := page
	for _, part := range []struct {
		marker string
		source []byte
	}{
		{"@JS_HASH@", integrity(script)}, {"@CSS_HASH@", integrity(css)}, {"@JS@", script}, {"@CSS@", css},
	} {
		if bytes.Count(out, []byte(part.marker)) != 1 {
			return nil, errors.New("missing page element")
		}
		out = bytes.Replace(out, []byte(part.marker), part.source, 1)
	}
	return bytes.Replace(out, marker, data, 1), nil
}

func save(path string, body []byte) error {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(body)
	if e = errors.Join(e, f.Close()); e != nil {
		_ = os.Remove(path)
	}
	return e
}

func main() {
	choice := flag.String("study", "all", "workflow, feedback, routing, chain or all")
	out := flag.String("out", "", "new local HTML file")
	check := flag.Bool("check", false, "verify local recordings and print page checksum only")
	flag.Parse()
	if (*check == (*out != "")) || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	b, e := render(os.DirFS("."), *choice)
	if e == nil && !*check {
		e = save(*out, b)
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	label := *out
	if *check {
		label = "compare-" + *choice + ".html"
	}
	fmt.Printf("%s  %s\n", sha(b), label)
}
