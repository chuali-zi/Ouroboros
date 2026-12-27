// Command fitguards tests a trusted local adapter using fixed synthetic
// examples only. It has no access to product or sibling Go packages.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func compare(path string, got []byte) error {
	stored, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	if !bytes.Equal(stored, got) {
		return fmt.Errorf("%s differs (stored %s, observed %s)", path, digest(stored), digest(got))
	}
	return nil
}

func run() error {
	name := "adapt"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	adapter := flag.String("adapter", filepath.Join("..", "bin", name), "trusted local adapter executable")
	sample := flag.String("sample", "", "print one synthetic input by id and exit")
	check := flag.Bool("check", false, "recompute both stored reports, fail on deviations")
	save := flag.String("save-csv", "", "save individual observations in CSV, print Markdown")
	flag.Parse()
	if flag.NArg() != 0 || *check && *save != "" || *sample != "" && (*check || *save != "") {
		return errors.New("unexpected or incompatible arguments")
	}
	if *sample != "" {
		for _, x := range design() {
			if x.id == *sample {
				_, e := os.Stdout.Write(x.input)
				return e
			}
		}
		return errors.New("unknown synthetic input")
	}
	path, e := filepath.Abs(*adapter)
	if e != nil {
		return e
	}
	original, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	raw, e := exec.CommandContext(ctx, path, "-version").Output()
	if e != nil {
		return e
	}
	version := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(version, "Ouroboros Adapt v") || strings.ContainsAny(version, "\r\n") {
		return errors.New("unexpected version")
	}
	rows, e := collect(ctx, path)
	if e != nil {
		return e
	}
	if err := compare(path, original); err != nil {
		return errors.New("adapter changed while running")
	}
	table, e := records(rows)
	if e != nil {
		return e
	}
	md, diff := report(rows, table, version)
	if *check {
		if diff != 0 {
			return fmt.Errorf("%d of %d business results or warnings differ", diff, len(rows))
		}
		if e := compare(filepath.Join("results", "fitguards.csv"), table); e != nil {
			return e
		}
		if e := compare(filepath.Join("results", "fitguards.md"), md); e != nil {
			return e
		}
		fmt.Printf("fitguards OK (%d synthetic inputs, %s)\n", len(rows), version)
		return nil
	}
	if *save != "" {
		if e := os.WriteFile(*save, table, 0600); e != nil {
			return e
		}
	}
	_, e = os.Stdout.Write(md)
	return e
}

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, "fitguards:", e)
		os.Exit(1)
	}
}
