// Command contextboard builds a single static, offline review page for the
// fixed synthetic document-matching experiment. Run from the lab directory.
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
	"io"
	"io/fs"
	"os"
)

//go:embed page.html
var layout []byte

//go:embed style.css
var css []byte

//go:embed app.js
var js []byte

func hashSource(src []byte) []byte {
	d := sha256.Sum256(src)
	return []byte("sha256-" + base64.StdEncoding.EncodeToString(d[:]))
}

func render(d dataset) ([]byte, error) {
	raw, e := json.Marshal(d)
	if e != nil || bytes.ContainsAny(raw, "<>&") {
		return nil, errors.New("invalid study data")
	}
	b := layout
	for _, part := range []struct {
		key string
		src []byte
	}{
		{"@SCRIPT_SHA@", hashSource(js)}, {"@STYLE_SHA@", hashSource(css)},
		{"@STYLE@", css}, {"@SCRIPT@", js}, {"@DATA@", raw},
	} {
		if bytes.Count(b, []byte(part.key)) != 1 {
			return nil, errors.New("incomplete page template")
		}
		b = bytes.Replace(b, []byte(part.key), part.src, 1)
	}
	return b, nil
}

func save(path string, b []byte) error {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	n, e := f.Write(b)
	if n != len(b) && e == nil {
		e = io.ErrShortWrite
	}
	if e = errors.Join(e, f.Close()); e != nil {
		_ = os.Remove(path)
	}
	return e
}

func run(files fs.FS, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("contextboard", flag.ContinueOnError)
	file := flags.String("out", "", "new standalone HTML file")
	check := flags.Bool("check", false, "validate recorded data and print the page digest without writing files")
	if e := flags.Parse(args); e != nil {
		return e
	}
	if flags.NArg() != 0 || *check == (*file != "") {
		return errors.New("choose -check or -out context.html")
	}
	d, e := load(files)
	if e != nil {
		return e
	}
	b, e := render(d)
	if e != nil {
		return e
	}
	name := "context.html"
	if !*check {
		name = *file
		if e = save(name, b); e != nil {
			return e
		}
	}
	_, e = fmt.Fprintf(out, "%s  %s\n", sha(b), name)
	return e
}

func main() {
	if e := run(os.DirFS("."), os.Args[1:], os.Stdout); e != nil && !errors.Is(e, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
